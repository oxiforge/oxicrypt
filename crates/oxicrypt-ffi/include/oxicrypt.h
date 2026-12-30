/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * oxicrypt — pure-Rust cryptographic module targeting FIPS 140-3 Level 1
 *
 * This header is GENERATED from the Rust source by cbindgen.
 * Do not edit by hand: edit the Rust source or cbindgen.toml and rerun
 * the build.
 *
 * The C ABI shim resides OUTSIDE the FIPS 140-3 module boundary.
 * The CMVP Security Policy is withheld from the repository: see
 * docs/security-policy/README.md.
 *
 * Generated headers are committed under version control and verified
 * by CI to match cbindgen's deterministic output.
 */


#ifndef OXICRYPT_H
#define OXICRYPT_H

#include <stddef.h>
#include <stdint.h>

/*
 * Buffer contract of every oxi_aes_* function.
 *
 * Every oxi_aes_* function that returns int checks its arguments in six
 * steps and returns the first failure:
 *
 * 1. Its pointers. A NULL required pointer returns OXI_RESULT_NULL_POINTER
 *    (10), before any other check: the key handle, the DRBG handle, the key
 *    bytes of a `_key_new` whatever `key_len` is, and every buffer of fixed
 *    size (an IV, a salt, a counter, a data unit number, a tag, a MAC,
 *    `iv_out`, `tag_out`, `content_type_out`, `written`, and the `out` of a
 *    `_key_new`, a `_key_invocations` or a `_key_records_left`), and the
 *    `record`, `record_out` and `content_out` of a TLS record function,
 *    whatever their lengths. Then OXI_RESULT_INVALID_INPUT (5) is returned
 *    for
 *    - a key handle of another mode;
 *    - any other pointer that is NULL with a non-zero length, the CCM nonce
 *      included: NULL with a length of 0 is an empty buffer;
 *    - a length above SIZE_MAX / 2, or a range that runs past the top of
 *      the address space;
 *    - an output range that shares a byte with an input, with another
 *      output or with a handle, and an input that shares a byte with a
 *      handle, so in-place operation is refused.
 * 2. The module state: OXI_RESULT_NOT_OPERATIONAL (1).
 * 3. In a `_key_new`, the key length, OXI_RESULT_INVALID_INPUT (5), then the
 *    active profile, OXI_RESULT_ALGORITHM_RESTRICTED (6).
 * 4. A handle that serves one call at a time.
 *    - In oxi_aes_gcm_seal, the DRBG handle: the active profile (6), a
 *      handle inherited from another process (5), a handle in use,
 *      OXI_RESULT_BUSY (32).
 *    - A TLS record key handle: one inherited from another process (5), one
 *      in use (32). Then, in a seal or an open, one built for the other
 *      direction (5), and one whose key is closed or at its limit,
 *      OXI_RESULT_KEY_EXHAUSTED (34).
 * 5. The lengths and the other arguments, with the codes each function
 *    states. The open of a TLS record reads the record's 5-byte header here.
 * 6. The operation, with its own codes.
 *
 * An operation allocates nothing before step 6, where memory that cannot be
 * had returns OXI_RESULT_INTERNAL (255). A `_key_new` allocates its handle
 * after step 2, so 255 comes before the codes of steps 3 and 5.
 *
 * The module state is read again before an output is written and before the
 * result of a verification is returned: if the module has failed,
 * OXI_RESULT_NOT_OPERATIONAL (1) is returned in its place.
 *
 * On any refusal every output buffer is left unwritten, except that when a
 * function has several outputs and a later copy is refused, the outputs
 * already copied are zeroed.
 */

/*
 * Buffer contract of the SHA-2, SHA-3, SHAKE and HMAC functions, one-shot
 * and with an OxiHash, OxiHmac or OxiShake handle.
 *
 * Every one of them that returns int checks its arguments in this order and
 * returns the first failure:
 *
 * 1. Its pointers. A NULL required pointer returns OXI_RESULT_NULL_POINTER
 *    (10), before any other check and whatever its length: a handle, the key
 *    of an HMAC function, a received MAC, every output, and the `out` of a
 *    constructor. Then OXI_RESULT_INVALID_INPUT (5) is returned for
 *    - `data_ptr` NULL with a non-zero length: NULL with a length of 0 is an
 *      empty message;
 *    - a length above SIZE_MAX / 2, or a range that runs past the top of
 *      the address space;
 *    - a handle of another type;
 *    - an output or a handle that shares a byte with any other range of the
 *      call, so in-place operation is refused. An output counts at its
 *      stated capacity. The key, the data and the received MAC of a one-shot
 *      verification may overlap: it has no output.
 * 2. The module state: OXI_RESULT_NOT_OPERATIONAL (1).
 * 3. In a one-shot function or a constructor, the active profile:
 *    OXI_RESULT_ALGORITHM_RESTRICTED (6).
 * 4. A handle a thread of the parent process held at fork,
 *    OXI_RESULT_INVALID_INPUT (5), then a handle in use, OXI_RESULT_BUSY
 *    (32).
 * 5. The lengths and the state of the handle, with the codes each function
 *    states.
 * 6. The operation, with its own codes.
 *
 * An operation allocates nothing before step 6, where memory that cannot be
 * had returns OXI_RESULT_INTERNAL (255). A constructor allocates its handle
 * after step 2, so 255 comes before the codes of steps 3 and 5.
 *
 * The module state is read again before an output or a handle is written, and
 * after the comparison of a verification: if the module has failed,
 * OXI_RESULT_NOT_OPERATIONAL (1) is returned, for a verification in place of
 * OXI_RESULT_OK (0) and of OXI_RESULT_TAG_MISMATCH (22). On any refusal every
 * output is left unwritten.
 */


/*
 C ABI status code returned by every `oxi_*` function that returns an `int`
 status: `Ok = 0` is success, and non-zero values are distinct failure
 modes.

 These functions return a value of their own instead, never an `OxiResult`:
 `oxi_abi_version` (the ABI number), `oxi_active_profile` (a profile code),
 `oxi_active_acceleration` (the acceleration setting, 0 or 1),
 `oxi_implementation_count` (a count), `oxi_is_operational` (1 or 0) and
 `oxi_integrity_status` (the integrity indicator). `lama_manifest` returns
 a string, and the `_free` functions return nothing.

 Layout is fixed (`#[repr(C)]`) so the C-side typedef has stable
 discriminants across cbindgen regenerations.
 */
typedef enum {
  /*
   Operation succeeded.
   */
  OXI_RESULT_OK = 0,
  /*
   The module is not in its `Operational` state: call `oxi_init`, or restart the process if
   a self-test has failed.
   */
  OXI_RESULT_NOT_OPERATIONAL = 1,
  /*
   Power-up self-test failed during init. Module is in terminal `Error` state.
   */
  OXI_RESULT_SELF_TEST_FAILED = 2,
  /*
   A conditional self-test failed during operation: a pairwise consistency test, or the
   validation of a new ECDH public key. The module is in its error state.
   */
  OXI_RESULT_CONDITIONAL_TEST_FAILED = 3,
  /*
   Reserved for a repeated initialisation. No function of this ABI returns it: a repeated
   `oxi_init` returns `Ok = 0` while the module is operational and `NotOperational = 1`
   otherwise.
   */
  OXI_RESULT_ALREADY_INITIALIZED = 4,
  /*
   An argument the function does not accept: an invalid domain element (scalar, point), a
   length out of range or above `SIZE_MAX / 2`, overlapping ranges, a range past the top of
   the address space, a key handle of another mode, or a DRBG handle inherited across
   `fork`. An `oxi_aes_*_key_new*` function returns it for a key length other than 16, 24 or
   32, for AES-XTS other than 32 or 64, for a TLS record key other than 16 or 32, and for a
   tag length, MAC length, data unit length, count or limit out of range;
   `oxi_aes_xts_key_new` also returns it for a key whose two halves are equal. A TLS record
   function returns it for a key handle that another process built or that was built for the
   other direction, for a content type of 0 to seal under TLS 1.3, and for a TLS 1.3 record
   that verifies and holds no content type, which closes the key. The ECDSA `_verify`
   functions return it for a public key that fails validation and for an `r` or `s` out of
   range. The RSA `_verify` functions return it for an invalid modulus or exponent and for a
   signature not below the modulus. The AES functions, the DRBG functions for their optional
   inputs, and the digest, HMAC, SHAKE, ECDSA `_verify` and RSA `_verify` functions for the
   message return it for a NULL pointer with a non-zero length where the pointer may be NULL
   with a length of 0. The ECDH shared-secret functions return it for a key handle of another
   type.

   The digest, HMAC and SHAKE functions also return it for:

   - a hash, HMAC or SHAKE handle of another type or kind;
   - a finalized hash or HMAC handle, and an update of a SHAKE handle after its first squeeze;
   - a hash, HMAC or SHAKE handle that another thread was using at a `fork`, in the child;
   - an HMAC key shorter than 14 bytes, or longer than 65,536;
   - a received MAC whose length is not that of the handle's MAC;
   - a message past the length bound of the SHA-2 function.
   */
  OXI_RESULT_INVALID_INPUT = 5,
  /*
   The active algorithm profile does not admit the service, or the DRBG passed to it. The
   profile cannot change without a process restart. A retired function returns this code
   under every profile.
   */
  OXI_RESULT_ALGORITHM_RESTRICTED = 6,
  /*
   A service the module names but does not provide.
   */
  OXI_RESULT_NOT_IMPLEMENTED = 7,
  /*
   The DRBG handle has no current instantiation: no `instantiate` has succeeded on it, or a
   later one failed after it had discarded the earlier state.
   */
  OXI_RESULT_UNINSTANTIATED = 8,
  /*
   The DRBG's reseed counter passed the SP 800-90A Tables 2 and 3 reseed
   interval and the DRBG cannot reseed itself. No exported function
   returns it: every C DRBG handle is seeded by the module and
   reseeds itself at the interval. It is returned by `generate` on an
   `oxicrypt_drbg` instance instantiated through the testing interface
   with a caller-supplied entropy input, which does not reseed itself at
   the interval.
   */
  OXI_RESULT_RESEED_REQUIRED = 9,
  /*
   Caller passed a NULL pointer where one is required, or a NULL pointer with a non-zero
   length. The AES functions, the DRBG functions for their optional inputs, and the digest,
   HMAC, SHAKE, ECDSA `_verify` and RSA `_verify` functions for the message return
   `InvalidInput = 5` in the second case.
   */
  OXI_RESULT_NULL_POINTER = 10,
  /*
   Caller-allocated output buffer is smaller than the documented minimum. For AES-KWP,
   `out_cap` is below the wrapped length or, once the key has verified, below the unwrapped
   length. For `oxi_hash_finalize` and `oxi_hmac_finalize`, `out_cap` is below the length of
   the digest or MAC. For a TLS record seal, `record_cap` is below the length of the record,
   and for an open, `content_cap` is below that of the decrypted body. Nothing is written to
   that buffer; `oxi_integrity_status_detail` still writes the size it needs to `*written`.
   */
  OXI_RESULT_BUFFER_TOO_SMALL = 11,
  /*
   Output bound exceeded. It is returned for:

   - a DRBG `generate` request above 65,536 bytes, `2^19` bits
     (SP 800-90A Rev. 1 Tables 2 and 3, `max_number_of_bits_per_request`),
     from `oxi_drbg_generate`, `oxi_hmac_drbg_<hash>_generate`,
     `oxi_hash_drbg_<hash>_generate` and `oxi_ctr_drbg_<aes>_generate_df`;
   - an HKDF output above `255 * HashLen` bytes (RFC 5869 §2.3), from
     `oxi_hkdf_<hash>`, `oxi_hkdf_sha256_expand` and
     `oxi_hkdf_sha384_expand`;
   - an HKDF-Expand-Label output above `255 * HashLen` bytes (RFC 5869
     §2.3), from `oxi_tls13_hkdf_expand_label_<hash>`;
   - a TLS 1.2 key block above 256 bytes, from
     `oxi_tls12_key_expansion_<hash>`;
   - a PBKDF2 or SP 800-108 output above the C functions' 16,320-byte
     maximum, from `oxi_pbkdf2_hmac_<hash>` and each `oxi_kbkdf_*`
     function;
   - a SHAKE request above 65,536 bytes, from `oxi_shake128`,
     `oxi_shake256` and `oxi_shake_squeeze`.

   A DRBG request can be split into several calls, and a longer SHAKE
   output comes from successive `oxi_shake_squeeze` calls on one handle.
   A KDF request cannot be split: a
   second call with the same inputs returns the same bytes, so the
   remedy there is an output within the maximum.
   */
  OXI_RESULT_OUTPUT_TOO_LONG = 12,
  /*
   An AES-CBC input is not a multiple of 16 bytes. An empty one returns
   `InvalidPayloadLength = 26`.
   */
  OXI_RESULT_NOT_BLOCK_ALIGNED = 20,
  /*
   An IV length is not the mode's. No exported function returns it: the
   C interface takes no IV length.
   */
  OXI_RESULT_INVALID_IV_LENGTH = 21,
  /*
   Cryptographic verification mismatched, or two compared strings differ.

   Covers the tag of AES-GCM, AES-CCM and a TLS record, a CMAC, an HMAC,
   the integrity check value of AES-KW and AES-KWP, and signature
   verification by every signature `_verify` function. For ECDSA and RSA
   it means only that the signature does not verify: an invalid public
   key, an `r` or `s` out of range or an RSA signature not below the
   modulus is `InvalidInput = 5`. The semantic is uniform: "the
   cryptographic verification primitive ran cleanly but the result
   disagrees with the claimed value." Distinct from
   [`OxiResult::InvalidInput`] (= 5), which signals input that failed
   to decode BEFORE any cryptographic comparison. `oxi_aes_ccm_open`
   also returns it for a nonce outside 7 to 13 bytes and for a
   ciphertext too long for its nonce. The AES functions write no
   output when they return this code.

   `oxi_secret_eq` returns it for two strings that it finds unequal.
   */
  OXI_RESULT_TAG_MISMATCH = 22,
  /*
   An AES-KW or AES-KWP input is too short or not a multiple of 8
   bytes: a KW plaintext below 16 bytes, a KW ciphertext below 24, a
   KWP ciphertext below 16, or any of these that is not a multiple of
   8; or an empty KWP plaintext. Or an AES-XTS input is not of the
   key's data unit length. Or a TLS record to open is shorter than its
   5-byte header, or its length field is under the least its version
   allows or is not the length of what follows the header.
   */
  OXI_RESULT_LENGTH_MISMATCH = 23,
  /*
   `oxi_aes_ccm_seal` was given a nonce outside 7 to 13 bytes.
   `oxi_aes_ccm_open` returns `TagMismatch = 22` for one.
   */
  OXI_RESULT_INVALID_NONCE_LENGTH = 24,
  /*
   A tag or MAC length is not the key's. No exported function returns
   it: the C interface takes the length from the key, and a constructor
   given a length its mode does not allow returns `InvalidInput = 5`.
   */
  OXI_RESULT_INVALID_TAG_LENGTH = 25,
  /*
   An AES input is longer than the mode allows: a GCM text above
   2^36 − 32 bytes, an `oxi_aes_ccm_seal` payload of 2^(8 × (15 − n))
   bytes or more under a nonce of n bytes, a KW plaintext of 2^54
   semiblocks of 8 bytes or more, a KW ciphertext above 2^54
   semiblocks, a KWP plaintext above 2^32 − 8 bytes or a KWP ciphertext
   above 2^32. Or the content and padding of a TLS record are above 2^14
   bytes together, or the length field of one to open is above 2^14 + 17
   in TLS 1.3 or 2^14 + 24 in TLS 1.2. Or an AES-CBC input is empty.
   */
  OXI_RESULT_INVALID_PAYLOAD_LENGTH = 26,
  /*
   The associated data of an AES-GCM call is longer than 2^61 − 1
   bytes. No AES-CCM function returns it: associated data above
   `SIZE_MAX / 2` bytes returns `InvalidInput = 5`.
   */
  OXI_RESULT_INVALID_AAD_LENGTH = 27,
  /*
   The module was initialised without the pre-operational software
   integrity test, so it was never verified against its integrity
   signature. Distinct from `SelfTestFailed`: no test failed, none ran.
   */
  OXI_RESULT_INTEGRITY_UNVERIFIED = 28,
  /*
   A DRBG instantiate or reseed was given an entropy input shorter than
   the minimum for the instantiated security strength (SP 800-90A Rev. 1
   Tables 2 and 3). No exported function returns it: the C
   interface takes no entropy input, and the module's seed path supplies
   a full-length one. It is returned by the `oxicrypt_drbg` testing
   interface's caller-entropy forms: HMAC_DRBG and Hash_DRBG
   `instantiate` and `reseed`, and CTR_DRBG `instantiate_df` and
   `reseed_df`. Distinct from `InvalidInput = 5`, which an over-long
   input returns, as does CTR_DRBG `instantiate_no_df` or `reseed_no_df`
   seed material that is not exactly `seedlen` bytes.
   */
  OXI_RESULT_ENTROPY_INPUT_TOO_SHORT = 29,
  /*
   A DRBG instantiate was given a nonce shorter than half the
   instantiated security strength, the module's nonce floor
   (permitted by SP 800-90A Rev. 1 §9.1 step 8; a shorter nonce that
   would meet only the uniqueness condition of §8.6.7 is refused). No
   exported function returns it: the C interface takes no
   nonce, and the module's seed path supplies a full-length one. It is
   returned by the `oxicrypt_drbg` testing interface's caller-nonce
   forms: HMAC_DRBG and Hash_DRBG `instantiate`, and CTR_DRBG
   `instantiate_df`.
   */
  OXI_RESULT_NONCE_TOO_SHORT = 30,
  /*
   The random bit generator handed to a service has a security strength
   below what that service requires. Pass a DRBG of a higher strength.
   */
  OXI_RESULT_RBG_TOO_WEAK = 31,
  /*
   The DRBG handle, or the TLS record key, hash, HMAC or SHAKE handle, is
   in use by another call, or the module's seed path was held by another
   thread for longer than its wait bound. No output was written; retry
   after a pause. A call that finds the handle in use changes nothing.
   When the seed path was busy, an `oxi_aes_gcm_seal`
   whose DRBG was due a reseed has spent one invocation of its key, and
   an instantiation leaves its DRBG handle uninstantiated.
   */
  OXI_RESULT_BUSY = 32,
  /*
   The entropy source failed while seeding or testing. The module has
   entered its error state, and every later service returns
   `NotOperational = 1` until the process restarts.
   */
  OXI_RESULT_ENTROPY_UNAVAILABLE = 33,
  /*
   The key cannot serve the call within the number of invocations its
   mode permits under one key. Nothing was written and no IV was
   generated; establish a new key. An AES-GCM key has reached its limit,
   2^32 encryptions (SP 800-38D §8.3) or the lower limit it was given,
   and stays exhausted. An AES-CCM key refuses a call that would take its
   count past 2^61 block-cipher invocations (SP 800-38C §5.1) and leaves
   the count as it was, so a shorter message may still succeed. A TLS
   record key has sealed 23,726,566 records or opened 2^64 − 1, or an
   earlier failure has closed it, and it stays so.
   */
  OXI_RESULT_KEY_EXHAUSTED = 34,
  /*
   The DRBG passed to a P-256 or P-384 key generation or signature gave
   64 outputs in a row outside the range a private key or per-message
   secret is made from. A working DRBG does not do this: stop using that
   handle. Nothing was written, and the module stays operational.
   */
  OXI_RESULT_RBG_OUTPUT_REJECTED = 35,
  /*
   Memory could not be allocated, for the handle in a constructor or for
   the buffer in which an operation stages its output, as every AES
   operation but `oxi_aes_cmac_verify` and the three functions that write
   SHAKE output do. Or a case that should not
   happen, including an error variant this mapping does not name.
   */
  OXI_RESULT_INTERNAL = 255,
} OxiResult;

/*
 Opaque AES-CBC key handle: a key of 16, 24 or 32 bytes. Built by
 [`oxi_aes_cbc_key_new`], released by [`oxi_aes_cbc_key_free`], and
 refused with `InvalidInput = 5` by the symbols of every other mode,
 which read the allocation's leading `OxiKeyHeader` (a mode kind and a
 magic this crate writes at construction) before any typed access.

 Any number of threads may call the mode's functions with the same handle
 at the same time: every function takes the handle shared, and no call
 changes any state through it. [`oxi_aes_cbc_key_free`] alone requires
 that no other thread is using the handle.
 */
typedef struct OxiAesCbcKey OxiAesCbcKey;

/*
 Opaque AES-CCM key handle: a key of 16, 24 or 32 bytes, its tag length
 and its count of block-cipher invocations. Built by the
 `oxi_aes_ccm_key_new` functions, released by [`oxi_aes_ccm_key_free`],
 and refused with `InvalidInput = 5` by the symbols of every other mode,
 which read the allocation's leading `OxiKeyHeader` (a mode kind and a
 magic this crate writes at construction) before any typed access.

 Any number of threads may call the mode's functions with the same handle
 at the same time: every function takes the handle shared, and the only
 state a call changes through it is the CCM invocation count, which is
 atomic. [`oxi_aes_ccm_key_free`] alone requires that no other thread is
 using the handle.
 */
typedef struct OxiAesCcmKey OxiAesCcmKey;

/*
 Opaque CMAC key handle: a key of 16, 24 or 32 bytes and its MAC length.
 Built by [`oxi_aes_cmac_key_new`], released by [`oxi_aes_cmac_key_free`],
 and refused with `InvalidInput = 5` by the symbols of every other mode,
 which read the allocation's leading `OxiKeyHeader` (a mode kind and a
 magic this crate writes at construction) before any typed access.

 Any number of threads may call the mode's functions with the same handle
 at the same time: every function takes the handle shared, and no call
 changes any state through it. [`oxi_aes_cmac_key_free`] alone requires
 that no other thread is using the handle.
 */
typedef struct OxiAesCmacKey OxiAesCmacKey;

/*
 Opaque AES-CTR key handle: a key of 16, 24 or 32 bytes. Built by
 [`oxi_aes_ctr_key_new`], released by [`oxi_aes_ctr_key_free`], and
 refused with `InvalidInput = 5` by the symbols of every other mode,
 which read the allocation's leading `OxiKeyHeader` (a mode kind and a
 magic this crate writes at construction) before any typed access.

 Any number of threads may call the mode's functions with the same handle
 at the same time: every function takes the handle shared, and no call
 changes any state through it. [`oxi_aes_ctr_key_free`] alone requires
 that no other thread is using the handle.
 */
typedef struct OxiAesCtrKey OxiAesCtrKey;

/*
 Opaque AES-GCM key handle: a key of 16, 24 or 32 bytes and its count of
 encryptions. Built by the `oxi_aes_gcm_key_new` functions, released by
 [`oxi_aes_gcm_key_free`], and refused with `InvalidInput = 5` by the
 symbols of every other mode, which read the allocation's leading
 `OxiKeyHeader` (a mode kind and a magic this crate writes at
 construction) before any typed access.

 Any number of threads may call the mode's functions with the same handle
 at the same time: every function takes the handle shared, and the only
 state a call changes through it is the GCM invocation count, which is
 atomic. [`oxi_aes_gcm_key_free`] alone requires that no other thread is
 using the handle.
 */
typedef struct OxiAesGcmKey OxiAesGcmKey;

/*
 Opaque AES key-wrap key handle: a key of 16, 24 or 32 bytes for KW and
 KWP, in both the forward and the inverse-cipher variants. Built by
 [`oxi_aes_kw_key_new`], released by [`oxi_aes_kw_key_free`], and refused
 with `InvalidInput = 5` by the symbols of every other mode, which read
 the allocation's leading `OxiKeyHeader` (a mode kind and a magic this
 crate writes at construction) before any typed access.

 Any number of threads may call the mode's functions with the same handle
 at the same time: every function takes the handle shared, and no call
 changes any state through it. [`oxi_aes_kw_key_free`] alone requires
 that no other thread is using the handle.
 */
typedef struct OxiAesKwKey OxiAesKwKey;

/*
 Opaque handle of an AES-GCM key for the records of one direction of a TLS
 1.2 connection (RFC 5288 §3): a write key of 16 or 32 bytes, its 4-byte
 salt and a sequence number, which starts at 0 and which no function sets.
 A seal uses the salt and the sequence number as the IV, and writes the
 number into the record as its 8 explicit bytes (RFC 9325 §7.2.1). Built by
 [`oxi_aes_tls12_seal_key_new`] or [`oxi_aes_tls12_open_key_new`], which
 fix its direction, and released by [`oxi_aes_tls12_key_free`].

 These handle types begin with a header that names the type, and their
 functions refuse this handle with `InvalidInput = 5`: `OxiAesGcmKey`,
 `OxiAesCcmKey`, `OxiAesCbcKey`, `OxiAesCtrKey`, `OxiAesKwKey`,
 `OxiAesCmacKey`, `OxiAesXtsKey`, `OxiAesTls13Key`, `OxiHash`, `OxiHmac`
 and `OxiShake`. Their free functions free nothing when given it. No other
 handle type is checked: a function takes for it only a handle from that
 type's own constructors, and this handle in its place is undefined
 behaviour.

 The handle serves one call at a time, since each seal and open changes
 the sequence number. A call that finds another in progress returns
 `Busy = 32` and changes nothing. [`oxi_aes_tls12_key_free`] requires that
 no other thread is using the handle.

 # When a key ends

 A seal key seals 23,726,566 records, the whole number below 2^24.5 (RFC
 9325 §4.4), and an open key opens 2^64 − 1. A key at its limit returns
 `KeyExhausted = 34` for every later seal or open, and so does a closed
 key. These close a key:

 - a seal that fails after it has taken its sequence number;
 - an open whose tag does not verify. No constructor makes a key that
   tolerates one: TLS 1.2 has no case in which a receiver continues after a
   record fails.

 [`oxi_aes_tls12_key_records_left`] gives 0 for a key that has ended.

 # What the calling TLS implementation does

 The module does what this header states and no more. The caller:

 - gives every constructor key material that was newly established and that
   no constructor of a seal key has had before. The same key bytes are
   never set to seal a second time, in this handle or in another, because
   the sequence number would start again at 0 and repeat every IV. They are
   never set in a seal key and in an [`OxiAesGcmKey`] either. The module
   cannot see this and does not check it;
 - uses a key for one direction of one connection;
 - never saves, restores or carries a record key to another process. After
   the end of the process it runs a new handshake. A key used in a process
   other than the one that built it, such as a forked child, is refused.
   The check compares process ids: the system may give the id of a process
   that has ended to a descendant of it, and two living processes in
   different process-id namespaces can have one id;
 - ends the connection when a seal or an open fails, and sends the alert
   on that first failure, `bad_record_mac` for `TagMismatch = 22`;
 - runs a new handshake when a key returns `KeyExhausted = 34` at its
   limit, and sets the new keys in new record keys, or ends the connection.
   TLS 1.2 has no key update;
 - decides which content types and versions its connection state allows,
   refuses empty handshake and alert records, parses alerts, and sends
   every alert. A seal writes any content type it is given. An open returns
   the type byte as it was received and does not return the version bytes.
 */
typedef struct OxiAesTls12Key OxiAesTls12Key;

/*
 Opaque handle of an AES-GCM key for the records of one direction of a TLS
 1.3 connection (RFC 8446 §5.2): a traffic key of 16 or 32 bytes, its
 12-byte IV value and a sequence number, which starts at 0 and which no
 function sets. Each record is sealed or opened under the IV of RFC 8446
 §5.3, which the module makes from the IV value and the sequence number.
 Built by [`oxi_aes_tls13_seal_key_new`] or [`oxi_aes_tls13_open_key_new`],
 which fix its direction, and released by [`oxi_aes_tls13_key_free`].

 These handle types begin with a header that names the type, and their
 functions refuse this handle with `InvalidInput = 5`: `OxiAesGcmKey`,
 `OxiAesCcmKey`, `OxiAesCbcKey`, `OxiAesCtrKey`, `OxiAesKwKey`,
 `OxiAesCmacKey`, `OxiAesXtsKey`, `OxiAesTls12Key`, `OxiHash`, `OxiHmac`
 and `OxiShake`. Their free functions free nothing when given it. No other
 handle type is checked: a function takes for it only a handle from that
 type's own constructors, and this handle in its place is undefined
 behaviour.

 The handle serves one call at a time, since each seal and open changes
 the sequence number. A call that finds another in progress returns
 `Busy = 32` and changes nothing. [`oxi_aes_tls13_key_free`] requires that
 no other thread is using the handle.

 # When a key ends

 A seal key seals 23,726,566 records, the whole number below 2^24.5 (RFC
 8446 §5.5), and an open key opens 2^64 − 1. A key at its limit returns
 `KeyExhausted = 34` for every later seal or open, and so does a closed
 key. These close a key:

 - a seal that fails after it has taken its sequence number;
 - an open whose tag does not verify, unless the key was built with a
   `skip_bytes` above 0 and is still skipping;
 - an open of a record that verifies and holds no content type.

 [`oxi_aes_tls13_key_records_left`] gives 0 for a key that has ended.

 # What the calling TLS implementation does

 The module does what this header states and no more. The caller:

 - gives every constructor key material that was newly established and that
   no constructor of a seal key has had before. The same key bytes are
   never set to seal a second time, in this handle or in another, because
   the sequence number would start again at 0 and repeat every IV. They are
   never set in a seal key and in an [`OxiAesGcmKey`] either. The module
   cannot see this and does not check it;
 - uses a key for one direction of one connection;
 - never saves, restores or carries a record key to another process. After
   the end of the process it runs a new handshake. A key used in a process
   other than the one that built it, such as a forked child, is refused.
   The check compares process ids: the system may give the id of a process
   that has ended to a descendant of it, and two living processes in
   different process-id namespaces can have one id;
 - ends the connection when a seal or an open fails, and sends the alert
   on that first failure: `bad_record_mac` for `TagMismatch = 22`, and
   `unexpected_message` for a record with no content type. The one
   exception is a `TagMismatch = 22` from a key that is still skipping,
   which [`oxi_aes_tls13_key_records_left`] shows by giving a number above
   0: the caller drops that record and continues;
 - rekeys when a key returns `KeyExhausted = 34` at its limit, and sets the
   new keys in new record keys (RFC 8446 §4.6.3), or ends the connection;
 - decides which content types its connection state allows, refuses empty
   handshake and alert records and a protected `change_cipher_spec`, drops
   the unprotected `change_cipher_spec` of the compatibility mode before it
   calls [`oxi_aes_tls13_open`], parses alerts, and sends every alert.
 */
typedef struct OxiAesTls13Key OxiAesTls13Key;

/*
 Opaque AES-XTS key handle: a key of 32 or 64 bytes, Key1 then Key2, and
 its data unit length. Built by [`oxi_aes_xts_key_new`], released by
 [`oxi_aes_xts_key_free`], and refused with `InvalidInput = 5` by the
 symbols of every other mode, which read the allocation's leading
 `OxiKeyHeader` (a mode kind and a magic this crate writes at
 construction) before any typed access.

 Any number of threads may call the mode's functions with the same handle
 at the same time: every function takes the handle shared, and no call
 changes any state through it. [`oxi_aes_xts_key_free`] alone requires
 that no other thread is using the handle.
 */
typedef struct OxiAesXtsKey OxiAesXtsKey;

/*
 Opaque CTR_DRBG-AES-128 handle. See `OxiHmacDrbgSha256`, and
 `oxi_ctr_drbg_aes128_free` for its zeroization.

 The handle is seeded by the module: `_instantiate_from_module` draws its
 entropy input and nonce from the module's seed path, and the DRBG reseeds
 itself from the same path after 2^17 bits of output and at the SP 800-90A
 reseed interval. A forked
 child inherits a copy that returns `InvalidInput = 5` until the child
 re-instantiates it with `_instantiate_from_module`. The handle has no
 busy flag: callers serialise all calls on one handle.

 */
typedef struct OxiCtrDrbgAes128 OxiCtrDrbgAes128;

/*
 Opaque CTR_DRBG-AES-192 handle. See `OxiCtrDrbgAes128`.

 The handle is seeded by the module: `_instantiate_from_module` draws its
 entropy input and nonce from the module's seed path, and the DRBG reseeds
 itself from the same path after 2^17 bits of output and at the SP 800-90A
 reseed interval. A forked
 child inherits a copy that returns `InvalidInput = 5` until the child
 re-instantiates it with `_instantiate_from_module`. The handle has no
 busy flag: callers serialise all calls on one handle.

 */
typedef struct OxiCtrDrbgAes192 OxiCtrDrbgAes192;

/*
 Opaque CTR_DRBG-AES-256 handle. See `OxiCtrDrbgAes128`.

 The handle is seeded by the module: `_instantiate_from_module` draws its
 entropy input and nonce from the module's seed path, and the DRBG reseeds
 itself from the same path after 2^17 bits of output and at the SP 800-90A
 reseed interval. A forked
 child inherits a copy that returns `InvalidInput = 5` until the child
 re-instantiates it with `_instantiate_from_module`. The handle has no
 busy flag: callers serialise all calls on one handle.

 */
typedef struct OxiCtrDrbgAes256 OxiCtrDrbgAes256;

/*
 Opaque handle to one of the nine SP 800-90A DRBGs, seeded by the module.

 After fork, the child inherits a copy of every handle. The copy is refused in the child with
 `InvalidInput = 5` until the child re-instantiates it with `oxi_drbg_instantiate`, so parent
 and child never produce the same output. The child may construct a new handle instead.
 One thread of the child takes the inherited handle over; another thread calling on it
 meanwhile receives `Busy = 32`. If the re-instantiation fails, the handle holds no state
 from the parent and returns `Uninstantiated = 8` until it is instantiated. The check
 compares the caller's process id with the one recorded at instantiation and with the one
 recorded by the call holding the handle, so a handle a parent thread was instantiating
 for the first time at the fork is inherited too. A handle with no current instantiation and
 not in use at the fork is not refused: it returns `Uninstantiated = 8`, as in the parent. A process
 id reused after the parent exits is not detected, and neither is a child in another
 process-id namespace that has its parent's id.

 A call that finds the handle in use by another call of this process returns `Busy = 32` and
 changes nothing: retry after a pause. A hold inherited from a thread of the parent is not
 `Busy`: `oxi_drbg_instantiate` takes the handle over in every case. Calls on one handle from
 several threads are otherwise safe.

 Every `oxi_drbg_*` function that returns `int` returns the first of:

 - `NullPointer = 10`: a NULL handle or output;
 - `InvalidInput = 5`: an optional input that is NULL with a non-zero length, a length above
   `SIZE_MAX / 2`, a range past the top of the address space, or a range that overlaps the
   output or the handle;
 - `NotOperational = 1`: the module is not operational;
 - `AlgorithmRestricted = 6`: the active profile does not permit the DRBG;
 - `InvalidInput = 5`: an inherited handle, from every function but `oxi_drbg_instantiate`,
   which returns it for an inherited handle only when the personalization string is too long;
 - `Busy = 32`: the handle is in use;
 - the codes the function states, and `Uninstantiated = 8`, from every function but
   `oxi_drbg_instantiate`, for a handle with no current instantiation;
 - `NotOperational = 1`: the module left the operational state during the call.

 Calling `oxi_drbg_free` on a handle another thread is using is undefined behaviour, as for
 every handle.

 */
typedef struct OxiDrbg OxiDrbg;

/*
 The private key of one ECDH P-256 key agreement, made by
 [`oxi_ecdh_p256_private_key_new_generate_rbg`]. One call of
 [`oxi_ecdh_p256_private_key_shared_secret`] consumes it, and
 [`oxi_ecdh_p256_private_key_free`] releases one that is not used. No
 function returns or accepts its bytes. One thread uses it at a time: the
 handle has no busy flag.

 After `fork` the child has its own copy of a key that was not used, and
 the library does not detect it. Use the key in one process only, and free
 the copy in the other.
 */
typedef struct OxiEcdhP256PrivateKey OxiEcdhP256PrivateKey;

/*
 The private key of one ECDH P-384 key agreement, made by
 [`oxi_ecdh_p384_private_key_new_generate_rbg`]. One call of
 [`oxi_ecdh_p384_private_key_shared_secret`] consumes it, and
 [`oxi_ecdh_p384_private_key_free`] releases one that is not used. No
 function returns or accepts its bytes. One thread uses it at a time: the
 handle has no busy flag.

 After `fork` the child has its own copy of a key that was not used, and
 the library does not detect it. Use the key in one process only, and free
 the copy in the other.
 */
typedef struct OxiEcdhP384PrivateKey OxiEcdhP384PrivateKey;

/*
 Opaque ECDSA P-256 private-key handle that has passed an IG 10.3.A
 pairwise consistency test at construction time.

 */
typedef struct OxiEcdsaP256PrivateKey OxiEcdsaP256PrivateKey;

/*
 Opaque ECDSA P-384 private-key handle that has passed an IG 10.3.A
 pairwise consistency test at construction time.

 */
typedef struct OxiEcdsaP384PrivateKey OxiEcdsaP384PrivateKey;

/*
 Opaque hash handle: one of the ten SHA-2 and SHA-3 digests, fixed by the
 constructor, over a message taken in parts. Built by an `oxi_sha*_new`
 function, released by [`oxi_hash_free`], and refused with
 `InvalidInput = 5` by the functions of the HMAC, SHAKE, AES key and ECDH
 key handles. No other function checks for it.

 Several threads may call [`oxi_hash_update`] and [`oxi_hash_finalize`]
 with the same handle: one call at a time holds it, and a call that finds
 it held returns `Busy = 32` and changes nothing. A handle no call held at
 a `fork` works in the child as in the parent, each continuing the same
 message. One a thread of the parent held is refused in the child with
 `InvalidInput = 5`, and the child frees it. A process id reused after the
 parent exits is not detected, and neither is a child in another process-id
 namespace that has its parent's id.
 */
typedef struct OxiHash OxiHash;

/*
 Opaque Hash_DRBG-SHA-256 handle. See `OxiHmacDrbgSha256`.

 The handle is seeded by the module: `_instantiate_from_module` draws its
 entropy input and nonce from the module's seed path, and the DRBG reseeds
 itself from the same path after 2^17 bits of output and at the SP 800-90A
 reseed interval. A forked
 child inherits a copy that returns `InvalidInput = 5` until the child
 re-instantiates it with `_instantiate_from_module`. The handle has no
 busy flag: callers serialise all calls on one handle.

 */
typedef struct OxiHashDrbgSha256 OxiHashDrbgSha256;

/*
 Opaque Hash_DRBG-SHA-384 handle. See `OxiHmacDrbgSha256`.

 The handle is seeded by the module: `_instantiate_from_module` draws its
 entropy input and nonce from the module's seed path, and the DRBG reseeds
 itself from the same path after 2^17 bits of output and at the SP 800-90A
 reseed interval. A forked
 child inherits a copy that returns `InvalidInput = 5` until the child
 re-instantiates it with `_instantiate_from_module`. The handle has no
 busy flag: callers serialise all calls on one handle.

 */
typedef struct OxiHashDrbgSha384 OxiHashDrbgSha384;

/*
 Opaque Hash_DRBG-SHA-512 handle. See `OxiHmacDrbgSha256`.

 The handle is seeded by the module: `_instantiate_from_module` draws its
 entropy input and nonce from the module's seed path, and the DRBG reseeds
 itself from the same path after 2^17 bits of output and at the SP 800-90A
 reseed interval. A forked
 child inherits a copy that returns `InvalidInput = 5` until the child
 re-instantiates it with `_instantiate_from_module`. The handle has no
 busy flag: callers serialise all calls on one handle.

 */
typedef struct OxiHashDrbgSha512 OxiHashDrbgSha512;

/*
 Opaque HMAC handle: one of seven HMAC functions, fixed by the constructor,
 keyed, over a message taken in parts. Built by an `oxi_hmac_sha*_new`
 function, released by [`oxi_hmac_free`], and refused with
 `InvalidInput = 5` by the functions of the hash, SHAKE, AES key and ECDH
 key handles. No other function checks for it.

 Threads and `fork` are as for [`OxiHash`].
 */
typedef struct OxiHmac OxiHmac;

/*
 Opaque HMAC_DRBG-SHA-256 handle. The internal layout
 (`OxiHandle<HmacDrbgSha256>`) is implementation detail and not
 part of the C ABI; cbindgen renders this as an opaque struct.

 The handle is seeded by the module: `_instantiate_from_module` draws its
 entropy input and nonce from the module's seed path, and the DRBG reseeds
 itself from the same path after 2^17 bits of output and at the SP 800-90A
 reseed interval. A forked
 child inherits a copy that returns `InvalidInput = 5` until the child
 re-instantiates it with `_instantiate_from_module`. The handle has no
 busy flag: callers serialise all calls on one handle.

 */
typedef struct OxiHmacDrbgSha256 OxiHmacDrbgSha256;

/*
 Opaque HMAC_DRBG-SHA-384 handle. See `OxiHmacDrbgSha256`.

 The handle is seeded by the module: `_instantiate_from_module` draws its
 entropy input and nonce from the module's seed path, and the DRBG reseeds
 itself from the same path after 2^17 bits of output and at the SP 800-90A
 reseed interval. A forked
 child inherits a copy that returns `InvalidInput = 5` until the child
 re-instantiates it with `_instantiate_from_module`. The handle has no
 busy flag: callers serialise all calls on one handle.

 */
typedef struct OxiHmacDrbgSha384 OxiHmacDrbgSha384;

/*
 Opaque HMAC_DRBG-SHA-512 handle. See `OxiHmacDrbgSha256`.

 The handle is seeded by the module: `_instantiate_from_module` draws its
 entropy input and nonce from the module's seed path, and the DRBG reseeds
 itself from the same path after 2^17 bits of output and at the SP 800-90A
 reseed interval. A forked
 child inherits a copy that returns `InvalidInput = 5` until the child
 re-instantiates it with `_instantiate_from_module`. The handle has no
 busy flag: callers serialise all calls on one handle.

 */
typedef struct OxiHmacDrbgSha512 OxiHmacDrbgSha512;

/*
 Opaque RSA-2048 private-key handle that has passed an IG 10.3.A
 pairwise consistency test at construction time: its only constructor
 runs the test, so no handle exists that has not passed it.

 */
typedef struct OxiRsaPrivateKey2048 OxiRsaPrivateKey2048;

/*
 Opaque RSA-3072 private-key handle that has passed an IG 10.3.A
 pairwise consistency test at construction time.

 */
typedef struct OxiRsaPrivateKey3072 OxiRsaPrivateKey3072;

/*
 Opaque RSA-4096 private-key handle that has passed an IG 10.3.A
 pairwise consistency test at construction time.

 */
typedef struct OxiRsaPrivateKey4096 OxiRsaPrivateKey4096;

/*
 Opaque SHAKE handle: SHAKE128 or SHAKE256, fixed by the constructor, over
 a message taken in parts, whose output is read in parts. Built by
 [`oxi_shake128_new`] or [`oxi_shake256_new`], released by
 [`oxi_shake_free`], and refused with `InvalidInput = 5` by the functions
 of the hash, HMAC, AES key and ECDH key handles. No other function checks
 for it.

 Threads and `fork` are as for [`OxiHash`].
 */
typedef struct OxiShake OxiShake;

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

/*
 Return the LAMA API manifest as a NUL-terminated UTF-8 string with
 static lifetime.

 This is the shared-library half of LAMA discovery: an agent that has
 loaded the `.so` / `.dylib` / `.dll` resolves this symbol and reads the
 manifest describing every `oxi_*` entry point, rather than inferring
 the API from the header. The specification fixes both the name and the
 signature — `const char *lama_manifest(void)` — so this is the one
 exported symbol in this crate that does **not** carry the `oxi_`
 prefix: a name an agent has to guess would defeat the purpose.

 See <https://github.com/lamaspec/lama/blob/main/SPEC.md> §"Discovery".

 The returned pointer is valid for the lifetime of the loaded library
 and must not be freed. The manifest is metadata about the binary, not
 a service it provides, so this requires no initialisation and is
 callable before [`oxi_init`] and regardless of module state.

 # Safety

 No pointers in; always safe to call. The caller must treat the result
 as read-only and must not free it.
 */
const char *lama_manifest(void);

/*
 Return the ABI number of this C interface.

 The number is independent of the release version. It changes only when
 the interface breaks compatibility (a function removed, a parameter or
 return type changed, or an output size changed) and never when functions
 are added. Compatibility within a number runs one way: a library returning
 N serves a caller built against an earlier release of ABI N, but a caller
 that uses a function added later in ABI N cannot load an older library of
 the same number, which lacks it. The library's `SONAME` on Linux
 (`liboxicrypt_ffi.so.<N>`) and its macOS install name follow the number;
 Android keeps the plain `liboxicrypt_ffi.so`.

 A query about the interface, not a service: it requires no
 initialisation and is callable before [`oxi_init`] and in any module
 state. A library that predates this function does not export it.

 # Safety

 No pointers; always safe to call.
 */
int oxi_abi_version(void);

/*
 Initialise the FIPS module with the given algorithm profile,
 running all power-up KATs.

 `profile` selects the algorithm-restriction level:

 - `0` — Unrestricted (all approved algorithms available)
 - `1` — CNSA 2.0 (AES-256, SHA-384/512, ML-KEM-1024, ML-DSA-87,
   LMS, XMSS)
 - `2` — CNSA 1.0 (AES-256, SHA-384, P-384, RSA ≥ 3072, DH ≥ 3072)
 - `3` — Migration (both suites at once; not a CNSA profile)

 Any other value returns [`OxiResult::InvalidInput`] without
 performing initialisation, rather than silently defaulting an unknown
 code to a profile.

 Initialisation happens once per process, and **the first init's
 outcome is authoritative**. A later call runs no self-test: it
 returns [`OxiResult::Ok`] while the module is operational, and
 [`OxiResult::NotOperational`] once it is in its error state, which is
 terminal until the process restarts. A call made while another is
 running the self-tests waits for them, then does the same. A call in a
 child process forked while another thread ran the self-tests does not
 wait: it returns [`OxiResult::NotOperational`] at once, and the module
 in the child is in its error state. The child is recognised by its
 process id: one that has the id of the process that began the self-tests,
 as in another process-id namespace, is not recognised, and the call may
 not return. The active profile is the one the first successful call
 selected; a later call passing a *different* profile selector is
 accepted and the *original* profile remains active. Callers that need to
 verify which profile is in effect must call [`oxi_active_profile`] after
 `oxi_init` returns.

 This is [`oxi_init_accel`] with the acceleration setting 0, off. A
 caller that needs to know the setting in force, because another
 component of the process may have initialised the module first, calls
 [`oxi_active_acceleration`].

 One initialiser must be called before any cryptographic `oxi_*`
 function. Returns `0` on success or a non-zero `OxiResult` discriminant:
 - [`OxiResult::InvalidInput`] — `profile` is not 0 to 3. This is checked
   first, whatever the module state.
 - [`OxiResult::SelfTestFailed`] — a self-test this call ran failed, which
   puts the module in its error state.
 - [`OxiResult::NotOperational`] — the module is in its error state: an
   earlier or concurrent initialisation failed, or a conditional
   self-test or the entropy source has, whether before this call or
   while it ran the self-tests, or this process was forked while another
   thread ran them.

 # Safety

 No pointers; always safe to call.
 */
int oxi_init(int profile);

/*
 Initialise the FIPS module with the given algorithm profile and
 acceleration setting, running all power-up KATs.

 `profile` takes the values [`oxi_init`] lists. `acceleration` governs the
 implementations [`oxi_implementation_info`] lists:

 - `0` — off: every operation runs its portable implementation
 - `1` — on: every operation runs the first of its accelerated
   implementations, in list order, whose own self-test has passed in this
   process, and its portable implementation when there is none

 As with the profile, the first successful init fixes the setting for the
 life of the process, and a later call that names another setting changes
 nothing. [`oxi_active_acceleration`] reads the setting in force.

 The two arguments are checked first, in this order, whatever the module
 state:
 - [`OxiResult::InvalidInput`] — `profile` is not 0 to 3.
 - [`OxiResult::InvalidInput`] — `acceleration` is not 0 or 1.

 The module state decides the rest. A call that finds the module
 operational or in its error state runs no self-test, and one made while
 another is running the self-tests waits for them and runs none. A call in
 a child process forked while another thread ran the self-tests does not
 wait and runs none:
 - [`OxiResult::Ok`] — the module is operational, through this call or an
   earlier or concurrent one.
 - [`OxiResult::SelfTestFailed`] — a self-test this call ran failed, which
   puts the module in its error state.
 - [`OxiResult::NotOperational`] — the module is in its error state: an
   earlier or concurrent initialisation failed, or a conditional
   self-test or the entropy source has, whether before this call or
   while it ran the self-tests, or this process was forked while another
   thread ran them.

 # Safety

 No pointers; always safe to call.
 */
int oxi_init_accel(int profile, int acceleration);

/*
 Query the active algorithm profile.

 Returns:
 - `0` — Unrestricted, which is also the value before initialisation and
   once a failed one has returned
 - `1` — CNSA 2.0
 - `2` — CNSA 1.0
 - `3` — Migration (CNSA 1.0 + CNSA 2.0)

 # Safety

 No pointers; always safe to call.
 */
int oxi_active_profile(void);

/*
 Query the acceleration setting in force.

 Accepted in every module state. Returns:
 - `0` — off, which is also the value before initialisation and once a
   failed one has returned
 - `1` — on

 While an initialisation that selected on is failing, because the module
 entered its error state during the self-tests, another thread can read
 `1` until that call returns.

 # Safety

 No pointers; always safe to call.
 */
int oxi_active_acceleration(void);

/*
 The number of implementations [`oxi_implementation_info`] lists.

 Accepted in every module state. It is fixed for a build of the library
 and may differ between two, so a caller reads it rather than assuming a
 value.

 # Safety

 No pointers; always safe to call.
 */
uintptr_t oxi_implementation_count(void);

/*
 Describe one implementation of an operation that has more than one.

 `index` runs from 0 to [`oxi_implementation_count`] less one. The entries
 of one operation are adjacent, in the order the module tries them, the
 portable one last. On success this writes:

 - `*algorithm` — the name of the operation
 - `*name` — the name of the implementation, `portable` for the portable
   one
 - `*status` — `0`, not tested: the processor cannot run it, and it is not
   used; `1`, its own self-test passed in this process and the operation
   runs another implementation; `2`, its self-test passed and the
   operation runs it under the setting in force

 Both names are NUL-terminated strings that live as long as the loaded
 library and must not be freed or written.

 Returns, in the order checked, and on any code but `0` nothing is
 written:
 - [`OxiResult::NullPointer`] — `algorithm`, `name` or `status` is null.
 - [`OxiResult::InvalidInput`] — `index` is not below the count.
 - [`OxiResult::NotOperational`] — the module is not operational.
 - [`OxiResult::Ok`] — the three values were written.

 # Safety

 `algorithm`, `name` and `status` must each be NULL or valid and aligned
 for the write of one value of its type, and no two of them may overlap.
 */
int oxi_implementation_info(uintptr_t index,
                            const char **algorithm,
                            const char **name,
                            int *status);

/*
 Query whether the module is in the `Operational` state.

 Returns `1` if the module has completed power-up self-tests
 without failure and is currently servicing approved cryptographic
 requests, `0` otherwise (any other state: `PowerOff`, `SelfTest`,
 `Error`, `IntegrityUnverified`).

 This is a query, not a gate: each service makes its own state check,
 which returns `NotOperational = 1` outside the operational state,
 in the order its contract states. The query exists so C callers can present a
 clear "module ready" signal without needing to make a
 cryptographic call to discover the state.

 # Safety

 No pointers; always safe to call.
 */
int oxi_is_operational(void);

/*
 Returns the pre-operational integrity test's status indicator.

 | Value | Meaning |
 |---|---|
 | 0 | `NotRun` — the test has not run in this process |
 | 1 | `Passed` — the signature over the image verified |
 | 2 | `SignatureInvalid` — the image does not match its signature |
 | 3 | `SlotInvalid` — the slot is the unsigned template, as in an unsigned build or a signed one whose slot was overwritten; not on its own a reason to sign (see the remedies below) |
 | 4 | `Unreadable` — the test was **not performed**; do not sign, and obtain a fresh copy if it persists |
 | 5 | `CastNotRun` — the test was reached before its CASTs passed |
 | 6 | `Unknown` — the record held a value this module never writes |
 | 7 | `Refused` — the module refused a primitive, so the test was **not performed** |
 | 8 | `NoVerifyKey` — the library carries no verifying key, as in a key-less build or a signed one whose key was zeroed; as for 3 |
 | 9 | `KeyMismatch` — the slot was signed for a different key than the library embeds |
 | 10 | `SlotDamaged` — the slot, the key record or a bound import is damaged; do not re-sign |

 Remedies: no value is on its own a reason to sign the library. If you
 built it from source yourself and have not signed it yet, sign it with
 your own key; if you received it from anyone else, do not sign it and
 obtain a fresh copy from its publisher. For 2, 9 and 10, never sign it
 again.

 This exists because `oxi_init` cannot carry the distinction: a
 failing self-test returns [`OxiResult::SelfTestFailed`] whatever the
 cause, so `SignatureInvalid` and `Unreadable` are indistinguishable from
 its return value alone. An operator and a test laboratory must be able
 to tell those apart — a corrupt module from
 one signed for another key, one built without a key, and an environment
 that could not supply the module's own bytes — and this query is how
 that is retrieved.

 The value latches on the first run and nothing is re-run here, so a
 later call cannot revise it and this is safe to call from the error
 state.

 # Safety

 No pointers; always safe to call.
 */
int oxi_integrity_status(void);

/*
 Writes the fingerprint of the verifying key this library embeds: the
 SHA-256 of the encoded ML-DSA-87 public key, 32 bytes, to `out`.

 The fingerprint names the signer this build trusts: a project release
 embeds the project key, a source build the builder's own. It is recorded
 when the integrity test reads the key, so it is available after
 [`oxi_init`] whether or not the test passed, and it equals the
 fingerprint `oxicrypt-integrity-sign --show` prints for the file.

 Returns:
 - [`OxiResult::Ok`] — the fingerprint was written to `out[0..32]`.
 - [`OxiResult::NullPointer`] — `out` is null.
 - [`OxiResult::BufferTooSmall`] — `out_len` is less than 32. Nothing is
   written.
 - [`OxiResult::NotOperational`] — no fingerprint is known, and nothing
   is written. The integrity test has not read a key. `oxi_integrity_status`
   gives the reason: `NotRun` when no initialiser has reached the
   integrity test, for example because none has been called or an earlier
   self-test failed, `Unreadable` or `SlotDamaged` when the key record could not be
   read or is malformed, `NoVerifyKey` when the library embeds no key, and
   `Refused` when the module refused to hash the key.

 # Safety

 A non-NULL `out` must be valid for writes of `out_len` bytes.
 */
int oxi_integrity_key_fingerprint(uint8_t *out, uintptr_t out_len);

/*
 Writes the integrity test's failure in words, NUL-terminated UTF-8, to
 `out`: the cause the status value cannot carry, such as which slot
 defect, which memory route's error, or which lengths disagreed.

 `*written` always receives the number of bytes the text needs including
 its NUL, or 0 when there is none, so a caller can pass `out_len` 0 to
 size the buffer first.

 Returns:
 - [`OxiResult::Ok`] — the text and its NUL were written.
 - [`OxiResult::NullPointer`] — `written` is null, or `out` is null with a
   non-zero `out_len`; in the second case `*written` still receives the
   size.
 - [`OxiResult::BufferTooSmall`] — `out_len` is less than `*written`.
   Nothing is written to `out`.
 - [`OxiResult::NotOperational`] — the boot sequence's integrity test has
   not failed in this process, so there is no text; `*written` is 0.

 # Safety

 Each non-NULL pointer must be valid: `out` for writes of `out_len` bytes
 and `written` for the write of one `usize`.
 */
int oxi_integrity_status_detail(uint8_t *out, uintptr_t out_len, uintptr_t *written);

/*
 Derive the uncompressed SEC1 public key for an ECDSA P-256 private
 scalar (FIPS 186-5 §6.2.1).

 `d_ptr` must point to exactly 32 bytes (the private scalar). On
 success, writes 65 bytes (`0x04 || X(32) || Y(32)`) into
 `public_key_out`.

 Returns `Ok = 0` on success, `NullPointer = 10` if a pointer is NULL,
 `InvalidInput = 5` if the scalar is outside `[1, n-1]`,
 `NotOperational = 1` when the module is not operational, or
 `AlgorithmRestricted = 6` when the active profile does not admit the
 service.

 Deprecated, with no replacement in this release. The function takes the
 private key as bytes and runs no pairwise consistency test on it. It is
 removed at ABI 5, the next ABI number.

 # Safety

 Each non-NULL pointer must be valid: `d_ptr` for reads of 32 bytes and
 `public_key_out` for writes of 65 bytes.
 */
int oxi_ecdsa_p256_derive_public_key(const uint8_t *d_ptr, uint8_t *public_key_out);

/*
 Retired: signs nothing. It takes the private key and the per-message
 secret `k` of an ECDSA P-256 signature from the caller.

 Returns the first of, in this order:
 - `NullPointer = 10`: `d_ptr`, `k_ptr` or `sig_out` is NULL, or `msg_ptr`
   is NULL with a non-zero `msg_len`.
 - `InvalidInput = 5`: `msg_len` exceeds `SIZE_MAX / 2`, a range runs past
   the end of the address space, or the 64 bytes at `sig_out` overlap the
   message or the 32 bytes at `d_ptr` or `k_ptr`.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: every other call, under every profile. From
   this function the code means that the function is retired.

 `sig_out` is never written.

 Deprecated: use [`oxi_ecdsa_p256_private_key_sign_sha256`] on a key handle,
 which draws `k` from a DRBG inside the module. FIPS 186-5 §A.3 derives
 `k` from the output of an approved DRBG, and this function could not check
 where a caller's `k` came from. It is removed at ABI 5, the next ABI
 number.

 # Safety

 None: no pointer is read or written.
 */
int oxi_ecdsa_p256_sign_with_k(const uint8_t *d_ptr,
                               const uint8_t *msg_ptr,
                               uintptr_t msg_len,
                               const uint8_t *k_ptr,
                               uint8_t *sig_out);

/*
 Verify an ECDSA P-256 signature over `msg` against the public key
 at `public_key_ptr` (FIPS 186-5 §6.4.2).

 `public_key_ptr` must point to exactly 65 bytes (uncompressed SEC1)
 and `sig_ptr` to exactly 64 bytes (`r || s`).

 Returns the first of, in this order:
 - `NullPointer = 10`: `public_key_ptr` or `sig_ptr` is NULL.
 - `InvalidInput = 5`: `msg_ptr` is NULL with a non-zero `msg_len`,
   `msg_len` exceeds `SIZE_MAX / 2`, or a range runs past the end of the
   address space.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `NotOperational = 1`: the module leaves the operational state during
   the verification, whichever answer it was.
 - `InvalidInput = 5`: the public key fails validation, `r` or `s` is
   outside `[1, n-1]`, or the message is longer than 2^61 − 1 bytes
   (unproven: no test hashes one of 2^61 bytes here).
 - `TagMismatch = 22`: the signature does not verify.
 - `Ok = 0`: the signature is valid.

 # Safety

 `public_key_ptr` and `sig_ptr` must each be NULL or valid for reads of
 the length above, and `msg_ptr` NULL or valid for reads of `msg_len`
 bytes. No other thread may write any of the three during the call.
 */
int oxi_ecdsa_p256_verify(const uint8_t *public_key_ptr,
                          const uint8_t *msg_ptr,
                          uintptr_t msg_len,
                          const uint8_t *sig_ptr);

/*
 Derive the uncompressed SEC1 public key for an ECDSA P-384 private
 scalar (FIPS 186-5 §6.2.1).

 `d_ptr` must point to exactly 48 bytes. On success, writes 97
 bytes (`0x04 || X(48) || Y(48)`) into `public_key_out`.

 Returns `Ok = 0` on success, `NullPointer = 10` if a pointer is NULL,
 `InvalidInput = 5` if the scalar is outside `[1, n-1]`,
 `NotOperational = 1` when the module is not operational, or
 `AlgorithmRestricted = 6` when the active profile does not admit the
 service.

 Deprecated, with no replacement in this release. The function takes the
 private key as bytes and runs no pairwise consistency test on it. It is
 removed at ABI 5, the next ABI number.

 # Safety

 Each non-NULL pointer must be valid: `d_ptr` for reads of 48 bytes and
 `public_key_out` for writes of 97 bytes.
 */
int oxi_ecdsa_p384_derive_public_key(const uint8_t *d_ptr, uint8_t *public_key_out);

/*
 Retired: signs nothing. It takes the private key and the per-message
 secret `k` of an ECDSA P-384 signature from the caller.

 Returns the first of, in this order:
 - `NullPointer = 10`: `d_ptr`, `k_ptr` or `sig_out` is NULL, or `msg_ptr`
   is NULL with a non-zero `msg_len`.
 - `InvalidInput = 5`: `msg_len` exceeds `SIZE_MAX / 2`, a range runs past
   the end of the address space, or the 96 bytes at `sig_out` overlap the
   message or the 48 bytes at `d_ptr` or `k_ptr`.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: every other call, under every profile. From
   this function the code means that the function is retired.

 `sig_out` is never written.

 Deprecated: use [`oxi_ecdsa_p384_private_key_sign_sha384`] on a key handle,
 which draws `k` from a DRBG inside the module. FIPS 186-5 §A.3 derives
 `k` from the output of an approved DRBG, and this function could not check
 where a caller's `k` came from. It is removed at ABI 5, the next ABI
 number.

 # Safety

 None: no pointer is read or written.
 */
int oxi_ecdsa_p384_sign_with_k(const uint8_t *d_ptr,
                               const uint8_t *msg_ptr,
                               uintptr_t msg_len,
                               const uint8_t *k_ptr,
                               uint8_t *sig_out);

/*
 Verify an ECDSA P-384 signature over `msg` against the public key
 at `public_key_ptr` (FIPS 186-5 §6.4.2).

 `public_key_ptr` must point to exactly 97 bytes (uncompressed SEC1)
 and `sig_ptr` to exactly 96 bytes (`r || s`).

 Returns the first of, in this order:
 - `NullPointer = 10`: `public_key_ptr` or `sig_ptr` is NULL.
 - `InvalidInput = 5`: `msg_ptr` is NULL with a non-zero `msg_len`,
   `msg_len` exceeds `SIZE_MAX / 2`, or a range runs past the end of the
   address space.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `NotOperational = 1`: the module leaves the operational state during
   the verification, whichever answer it was.
 - `InvalidInput = 5`: the public key fails validation, or `r` or `s` is
   outside `[1, n-1]`.
 - `TagMismatch = 22`: the signature does not verify.
 - `Ok = 0`: the signature is valid.

 # Safety

 `public_key_ptr` and `sig_ptr` must each be NULL or valid for reads of
 the length above, and `msg_ptr` NULL or valid for reads of `msg_len`
 bytes. No other thread may write any of the three during the call.
 */
int oxi_ecdsa_p384_verify(const uint8_t *public_key_ptr,
                          const uint8_t *msg_ptr,
                          uintptr_t msg_len,
                          const uint8_t *sig_ptr);

/*
 HKDF-Extract with HMAC-SHA-256 (RFC 5869 §2.2), for the TLS 1.3 key
 schedule only (RFC 8446 §7.1): `PRK = HMAC-SHA-256(salt, ikm)`, written to
 `prk_out`.

 Buffers: `salt_ptr`, `salt_len` readable bytes, any length, with length 0
 the default salt of 32 zero bytes; `ikm_ptr`, `ikm_len` readable bytes;
 `prk_out`, 32 writable bytes.

 Gated on the service `TLS 1.3 KDF (HMAC-SHA-256)`, which every CNSA
 profile refuses, and `Migration` with them: HKDF over SHA-256 is refused
 under `Cnsa1`, `Cnsa2` and `Migration` in every form. All three admit the
 one-call [`oxi_hkdf_sha384`]; `Cnsa2` and `Migration` also admit
 [`oxi_hkdf_sha512`].

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when `salt_ptr` or
   `ikm_ptr` is NULL with a non-zero length or `prk_out` is NULL;
   `InvalidInput = 5` when its range runs past the top of the address
   space or `salt_len` or `ikm_len` exceeds `SIZE_MAX / 2`.
 - `InvalidInput = 5`: `prk_out` shares a byte with `salt_ptr` or `ikm_ptr`.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   `TLS 1.3 KDF (HMAC-SHA-256)`.
 - `InvalidInput = 5`: `ikm_len` is 0.
 - `NotOperational = 1`: the derivation fails, or the module leaves the
   operational state during the derivation or before the output is copied;
   `prk_out` then holds zeros for its 32 bytes.

 Every refusal before the last leaves `prk_out` untouched. The output is
 written only on success; the caller then owns it and zeroizes it.

 # Safety

 Each of `salt_ptr` and `ikm_ptr` must be NULL or valid for reads of its
 length, and `prk_out` NULL or valid for writes of 32 bytes.
 */
int oxi_hkdf_sha256_extract(const uint8_t *salt_ptr,
                            uintptr_t salt_len,
                            const uint8_t *ikm_ptr,
                            uintptr_t ikm_len,
                            uint8_t *prk_out);

/*
 HKDF-Expand with HMAC-SHA-256 (RFC 5869 §2.3), for the TLS 1.3 key
 schedule only (RFC 8446 §7.1): `okm_len` bytes expanded from the PRK at
 `prk_ptr` with the `info_ptr` bytes, written to `okm_out`.

 Buffers: `prk_ptr`, 32 readable bytes; `info_ptr`, `info_len` readable
 bytes; `okm_out`, `okm_len` writable bytes, 1 to 8,160 (255 × 32).

 Gated on the service `TLS 1.3 KDF (HMAC-SHA-256)`, which every CNSA
 profile refuses, and `Migration` with them: HKDF over SHA-256 is refused
 under `Cnsa1`, `Cnsa2` and `Migration` in every form. All three admit the
 one-call [`oxi_hkdf_sha384`]; `Cnsa2` and `Migration` also admit
 [`oxi_hkdf_sha512`].

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when `prk_ptr` is
   NULL, or `info_ptr` or `okm_out` is NULL with a non-zero length;
   `InvalidInput = 5` when its range runs past the top of the address
   space or `info_len` or `okm_len` exceeds `SIZE_MAX / 2`.
 - `InvalidInput = 5`: `okm_out` shares a byte with `prk_ptr` or `info_ptr`.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   `TLS 1.3 KDF (HMAC-SHA-256)`.
 - `InvalidInput = 5`: `okm_len` is 0.
 - `OutputTooLong = 12`: `okm_len` exceeds 8,160.
 - `NotOperational = 1`: the derivation fails, or the module leaves the
   operational state during the derivation or before the output is copied;
   `okm_out` then holds zeros for its `okm_len` bytes.

 Every refusal before the last leaves `okm_out` untouched. The output is
 written only on success; the caller then owns it and zeroizes it.

 # Safety

 `prk_ptr` must be NULL or valid for reads of 32 bytes, `info_ptr` NULL or
 valid for reads of `info_len` bytes, and `okm_out` NULL or valid for
 writes of `okm_len` bytes.
 */
int oxi_hkdf_sha256_expand(const uint8_t *prk_ptr,
                           const uint8_t *info_ptr,
                           uintptr_t info_len,
                           uint8_t *okm_out,
                           uintptr_t okm_len);

/*
 HKDF-Extract with HMAC-SHA-384 (RFC 5869 §2.2), for the TLS 1.3 key
 schedule only (RFC 8446 §7.1): `PRK = HMAC-SHA-384(salt, ikm)`, written to
 `prk_out`.

 Buffers: `salt_ptr`, `salt_len` readable bytes, any length, with length 0
 the default salt of 48 zero bytes; `ikm_ptr`, `ikm_len` readable bytes;
 `prk_out`, 48 writable bytes.

 Gated on the service `TLS 1.3 KDF (HMAC-SHA-384)`, which every CNSA
 profile refuses, and `Migration` with them. Under `Cnsa1`, `Cnsa2` and
 `Migration` call [`oxi_hkdf_sha384`], the one-call HKDF.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when `salt_ptr` or
   `ikm_ptr` is NULL with a non-zero length or `prk_out` is NULL;
   `InvalidInput = 5` when its range runs past the top of the address
   space or `salt_len` or `ikm_len` exceeds `SIZE_MAX / 2`.
 - `InvalidInput = 5`: `prk_out` shares a byte with `salt_ptr` or `ikm_ptr`.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   `TLS 1.3 KDF (HMAC-SHA-384)`.
 - `InvalidInput = 5`: `ikm_len` is 0.
 - `NotOperational = 1`: the derivation fails, or the module leaves the
   operational state during the derivation or before the output is copied;
   `prk_out` then holds zeros for its 48 bytes.

 Every refusal before the last leaves `prk_out` untouched. The output is
 written only on success; the caller then owns it and zeroizes it.

 # Safety

 Each of `salt_ptr` and `ikm_ptr` must be NULL or valid for reads of its
 length, and `prk_out` NULL or valid for writes of 48 bytes.
 */
int oxi_hkdf_sha384_extract(const uint8_t *salt_ptr,
                            uintptr_t salt_len,
                            const uint8_t *ikm_ptr,
                            uintptr_t ikm_len,
                            uint8_t *prk_out);

/*
 HKDF-Expand with HMAC-SHA-384 (RFC 5869 §2.3), for the TLS 1.3 key
 schedule only (RFC 8446 §7.1): `okm_len` bytes expanded from the PRK at
 `prk_ptr` with the `info_ptr` bytes, written to `okm_out`.

 Buffers: `prk_ptr`, 48 readable bytes; `info_ptr`, `info_len` readable
 bytes; `okm_out`, `okm_len` writable bytes, 1 to 12,240 (255 × 48).

 Gated on the service `TLS 1.3 KDF (HMAC-SHA-384)`, which every CNSA
 profile refuses, and `Migration` with them. Under `Cnsa1`, `Cnsa2` and
 `Migration` call [`oxi_hkdf_sha384`], the one-call HKDF.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when `prk_ptr` is
   NULL, or `info_ptr` or `okm_out` is NULL with a non-zero length;
   `InvalidInput = 5` when its range runs past the top of the address
   space or `info_len` or `okm_len` exceeds `SIZE_MAX / 2`.
 - `InvalidInput = 5`: `okm_out` shares a byte with `prk_ptr` or `info_ptr`.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   `TLS 1.3 KDF (HMAC-SHA-384)`.
 - `InvalidInput = 5`: `okm_len` is 0.
 - `OutputTooLong = 12`: `okm_len` exceeds 12,240.
 - `NotOperational = 1`: the derivation fails, or the module leaves the
   operational state during the derivation or before the output is copied;
   `okm_out` then holds zeros for its `okm_len` bytes.

 Every refusal before the last leaves `okm_out` untouched. The output is
 written only on success; the caller then owns it and zeroizes it.

 # Safety

 `prk_ptr` must be NULL or valid for reads of 48 bytes, `info_ptr` NULL or
 valid for reads of `info_len` bytes, and `okm_out` NULL or valid for
 writes of `okm_len` bytes.
 */
int oxi_hkdf_sha384_expand(const uint8_t *prk_ptr,
                           const uint8_t *info_ptr,
                           uintptr_t info_len,
                           uint8_t *okm_out,
                           uintptr_t okm_len);

/*
 Deprecated HKDF-Extract with HMAC-SHA-512, which derives nothing and
 returns `AlgorithmRestricted = 6` under every profile, `Unrestricted`
 included.

 Deprecated: use [`oxi_hkdf_sha512`], which runs HKDF-Extract and
 HKDF-Expand in one call and never releases the PRK. SP 800-56C Rev. 2
 §5.3 says of the key-derivation key that "Its value shall not be an
 output of the key-derivation procedure", and the TLS 1.3 KDF component
 (FIPS 140-3 IG 2.4.B) runs only over SHA-256 and SHA-384, the hashes of
 the RFC 8446 §B.4 cipher suites, so this function is not an approved
 service, and the module has no non-approved mode to run it in. It is
 removed at ABI 5, the next ABI number.

 Buffers: `salt_ptr`, `salt_len` readable bytes; `ikm_ptr`, `ikm_len`
 readable bytes; `prk_out`, 64 writable bytes. None is read or written.

 Returns the first of, in this order, and never `Ok = 0`:
 - Each pointer, in parameter order: `NullPointer = 10` when `salt_ptr` or
   `ikm_ptr` is NULL with a non-zero length or `prk_out` is NULL;
   `InvalidInput = 5` when its range runs past the top of the address
   space or `salt_len` or `ikm_len` exceeds `SIZE_MAX / 2`.
 - `InvalidInput = 5`: `prk_out` shares a byte with `salt_ptr` or `ikm_ptr`.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`, under every profile.

 Every result leaves `prk_out` untouched and allocates nothing.
 That nothing is allocated is unproven: no test counts allocations in
 this function.

 # Safety

 Each of `salt_ptr` and `ikm_ptr` must be NULL or valid for reads of its
 length, and `prk_out` NULL or valid for writes of 64 bytes.
 */
int oxi_hkdf_sha512_extract(const uint8_t *salt_ptr,
                            uintptr_t salt_len,
                            const uint8_t *ikm_ptr,
                            uintptr_t ikm_len,
                            uint8_t *prk_out);

/*
 Deprecated HKDF-Expand with HMAC-SHA-512, which derives nothing and
 returns `AlgorithmRestricted = 6` under every profile, `Unrestricted`
 included.

 Deprecated: use [`oxi_hkdf_sha512`], which runs HKDF-Extract and
 HKDF-Expand in one call and never takes the PRK from the caller. Its PRK
 is the output of [`oxi_hkdf_sha512_extract`], which SP 800-56C Rev. 2
 §5.3 forbids ("Its value shall not be an output of the key-derivation
 procedure"), and the TLS 1.3 KDF component (FIPS 140-3 IG 2.4.B) runs
 only over SHA-256 and SHA-384, the hashes of the RFC 8446 §B.4 cipher
 suites, so this function is not an approved service, and the module has
 no non-approved mode to run it in. It is removed at ABI 5, the next ABI
 number.

 Buffers: `prk_ptr`, 64 readable bytes; `info_ptr`, `info_len` readable
 bytes; `okm_out`, `okm_len` writable bytes. None is read or written.

 Returns the first of, in this order, and never `Ok = 0`:
 - Each pointer, in parameter order: `NullPointer = 10` when `prk_ptr` is
   NULL, or `info_ptr` or `okm_out` is NULL with a non-zero length;
   `InvalidInput = 5` when its range runs past the top of the address
   space or `info_len` or `okm_len` exceeds `SIZE_MAX / 2`.
 - `InvalidInput = 5`: `okm_out` shares a byte with `prk_ptr` or `info_ptr`.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`, under every profile, for every other
   `okm_len`.

 Every result leaves `okm_out` untouched and allocates nothing.
 That nothing is allocated is unproven: no test counts allocations in
 this function.

 # Safety

 `prk_ptr` must be NULL or valid for reads of 64 bytes, `info_ptr` NULL or
 valid for reads of `info_len` bytes, and `okm_out` NULL or valid for
 writes of `okm_len` bytes.
 */
int oxi_hkdf_sha512_expand(const uint8_t *prk_ptr,
                           const uint8_t *info_ptr,
                           uintptr_t info_len,
                           uint8_t *okm_out,
                           uintptr_t okm_len);

/*
 HKDF with HMAC-SHA-256 in one call (SP 800-56C Rev. 2 §5, RFC 5869):
 HKDF-Extract of `ikm` under `salt`, then HKDF-Expand of the result with
 `info` to `okm_len` bytes. The intermediate key is never written to
 caller memory. It is zeroized before the function returns (unproven: no
 test observes the cleared memory).

 Buffers: `salt`, `salt_len` readable bytes, any length, with length 0 the
 default salt of 32 zero bytes (RFC 5869 §2.2); `ikm`, `ikm_len` readable
 bytes, at least 1; `info`, `info_len` readable bytes; `okm_out`, `okm_len`
 writable bytes, 1 to 8,160 (255 × 32).

 Gated on the service `HKDF-SHA-256`.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when it is NULL with
   a non-zero length; `InvalidInput = 5` when its range runs past the top of
   the address space or its length exceeds `SIZE_MAX / 2`.
 - `InvalidInput = 5`: `okm_out` shares a byte with `salt`, `ikm` or `info`.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   `HKDF-SHA-256`.
 - `InvalidInput = 5`: `ikm_len` is 0.
 - `InvalidInput = 5`: `okm_len` is 0.
 - `OutputTooLong = 12`: `okm_len` exceeds 8,160.
 - `NotOperational = 1`: the derivation fails, or the module leaves the
   operational state during the derivation or before the output is copied;
   `okm_out` then holds zeros for its `okm_len` bytes.

 Every refusal before the last leaves `okm_out` untouched. The output is
 written only on success; the caller then owns it and zeroizes it.

 # Safety

 Each of `salt`, `ikm` and `info` must be NULL or valid for reads of its
 length, and `okm_out` NULL or valid for writes of `okm_len` bytes.
 */
int oxi_hkdf_sha256(const uint8_t *salt,
                    uintptr_t salt_len,
                    const uint8_t *ikm,
                    uintptr_t ikm_len,
                    const uint8_t *info,
                    uintptr_t info_len,
                    uint8_t *okm_out,
                    uintptr_t okm_len);

/*
 HKDF with HMAC-SHA-384 in one call (SP 800-56C Rev. 2 §5, RFC 5869):
 HKDF-Extract of `ikm` under `salt`, then HKDF-Expand of the result with
 `info` to `okm_len` bytes. The intermediate key is never written to
 caller memory. It is zeroized before the function returns (unproven: no
 test observes the cleared memory).

 Buffers: `salt`, `salt_len` readable bytes, any length, with length 0 the
 default salt of 48 zero bytes (RFC 5869 §2.2); `ikm`, `ikm_len` readable
 bytes, at least 1; `info`, `info_len` readable bytes; `okm_out`, `okm_len`
 writable bytes, 1 to 12,240 (255 × 48).

 Gated on the service `HKDF-SHA-384`.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when it is NULL with
   a non-zero length; `InvalidInput = 5` when its range runs past the top of
   the address space or its length exceeds `SIZE_MAX / 2`.
 - `InvalidInput = 5`: `okm_out` shares a byte with `salt`, `ikm` or `info`.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   `HKDF-SHA-384`.
 - `InvalidInput = 5`: `ikm_len` is 0.
 - `InvalidInput = 5`: `okm_len` is 0.
 - `OutputTooLong = 12`: `okm_len` exceeds 12,240.
 - `NotOperational = 1`: the derivation fails, or the module leaves the
   operational state during the derivation or before the output is copied;
   `okm_out` then holds zeros for its `okm_len` bytes.

 Every refusal before the last leaves `okm_out` untouched. The output is
 written only on success; the caller then owns it and zeroizes it.

 # Safety

 Each of `salt`, `ikm` and `info` must be NULL or valid for reads of its
 length, and `okm_out` NULL or valid for writes of `okm_len` bytes.
 */
int oxi_hkdf_sha384(const uint8_t *salt,
                    uintptr_t salt_len,
                    const uint8_t *ikm,
                    uintptr_t ikm_len,
                    const uint8_t *info,
                    uintptr_t info_len,
                    uint8_t *okm_out,
                    uintptr_t okm_len);

/*
 HKDF with HMAC-SHA-512 in one call (SP 800-56C Rev. 2 §5, RFC 5869):
 HKDF-Extract of `ikm` under `salt`, then HKDF-Expand of the result with
 `info` to `okm_len` bytes. The intermediate key is never written to
 caller memory. It is zeroized before the function returns (unproven: no
 test observes the cleared memory).

 Buffers: `salt`, `salt_len` readable bytes, any length, with length 0 the
 default salt of 64 zero bytes (RFC 5869 §2.2); `ikm`, `ikm_len` readable
 bytes, at least 1; `info`, `info_len` readable bytes; `okm_out`, `okm_len`
 writable bytes, 1 to 16,320 (255 × 64).

 Gated on the service `HKDF-SHA-512`.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when it is NULL with
   a non-zero length; `InvalidInput = 5` when its range runs past the top of
   the address space or its length exceeds `SIZE_MAX / 2`.
 - `InvalidInput = 5`: `okm_out` shares a byte with `salt`, `ikm` or `info`.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   `HKDF-SHA-512`.
 - `InvalidInput = 5`: `ikm_len` is 0.
 - `InvalidInput = 5`: `okm_len` is 0.
 - `OutputTooLong = 12`: `okm_len` exceeds 16,320.
 - `NotOperational = 1`: the derivation fails, or the module leaves the
   operational state during the derivation or before the output is copied;
   `okm_out` then holds zeros for its `okm_len` bytes.

 Every refusal before the last leaves `okm_out` untouched. The output is
 written only on success; the caller then owns it and zeroizes it.

 # Safety

 Each of `salt`, `ikm` and `info` must be NULL or valid for reads of its
 length, and `okm_out` NULL or valid for writes of `okm_len` bytes.
 */
int oxi_hkdf_sha512(const uint8_t *salt,
                    uintptr_t salt_len,
                    const uint8_t *ikm,
                    uintptr_t ikm_len,
                    const uint8_t *info,
                    uintptr_t info_len,
                    uint8_t *okm_out,
                    uintptr_t okm_len);

/*
 PBKDF2 with HMAC-SHA-256 (SP 800-132 §5.3): the master key of `key_len`
 bytes from `password` and `salt` over `iterations` iterations. Keys derived
 from passwords are for storage applications only.

 Buffers: `password`, `password_len` readable bytes, at least 10; `salt`,
 `salt_len` readable bytes, at least 16; `key_out`, `key_len` writable bytes,
 14 to 16,320. `iterations` is at least 1,000.

 Gated on the service `PBKDF2-HMAC-SHA-256`.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when it is NULL with
   a non-zero length; `InvalidInput = 5` when its range runs past the top of
   the address space or its length exceeds `SIZE_MAX / 2`.
 - `InvalidInput = 5`: `key_out` shares a byte with `password` or `salt`.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   `PBKDF2-HMAC-SHA-256`.
 - `InvalidInput = 5`: `password_len` is below 10.
 - `InvalidInput = 5`: `salt_len` is below 16.
 - `InvalidInput = 5`: `iterations` is below 1,000.
 - `InvalidInput = 5`: `key_len` is below 14.
 - `OutputTooLong = 12`: `key_len` exceeds 16,320.
 - `NotOperational = 1`: the derivation fails, or the module leaves the
   operational state during the derivation or before the output is copied;
   `key_out` then holds zeros for its `key_len` bytes.

 Every refusal before the last leaves `key_out` untouched. The output is
 written only on success; the caller then owns it and zeroizes it.

 # Safety

 Each of `password` and `salt` must be NULL or valid for reads of its length,
 and `key_out` NULL or valid for writes of `key_len` bytes.
 */
int oxi_pbkdf2_hmac_sha256(const uint8_t *password,
                           uintptr_t password_len,
                           const uint8_t *salt,
                           uintptr_t salt_len,
                           uint32_t iterations,
                           uint8_t *key_out,
                           uintptr_t key_len);

/*
 PBKDF2 with HMAC-SHA-384 (SP 800-132 §5.3): the master key of `key_len`
 bytes from `password` and `salt` over `iterations` iterations. Keys derived
 from passwords are for storage applications only.

 Buffers: `password`, `password_len` readable bytes, at least 10; `salt`,
 `salt_len` readable bytes, at least 16; `key_out`, `key_len` writable bytes,
 14 to 16,320. `iterations` is at least 1,000.

 Gated on the service `PBKDF2-HMAC-SHA-384`.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when it is NULL with
   a non-zero length; `InvalidInput = 5` when its range runs past the top of
   the address space or its length exceeds `SIZE_MAX / 2`.
 - `InvalidInput = 5`: `key_out` shares a byte with `password` or `salt`.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   `PBKDF2-HMAC-SHA-384`.
 - `InvalidInput = 5`: `password_len` is below 10.
 - `InvalidInput = 5`: `salt_len` is below 16.
 - `InvalidInput = 5`: `iterations` is below 1,000.
 - `InvalidInput = 5`: `key_len` is below 14.
 - `OutputTooLong = 12`: `key_len` exceeds 16,320.
 - `NotOperational = 1`: the derivation fails, or the module leaves the
   operational state during the derivation or before the output is copied;
   `key_out` then holds zeros for its `key_len` bytes.

 Every refusal before the last leaves `key_out` untouched. The output is
 written only on success; the caller then owns it and zeroizes it.

 # Safety

 Each of `password` and `salt` must be NULL or valid for reads of its length,
 and `key_out` NULL or valid for writes of `key_len` bytes.
 */
int oxi_pbkdf2_hmac_sha384(const uint8_t *password,
                           uintptr_t password_len,
                           const uint8_t *salt,
                           uintptr_t salt_len,
                           uint32_t iterations,
                           uint8_t *key_out,
                           uintptr_t key_len);

/*
 PBKDF2 with HMAC-SHA-512 (SP 800-132 §5.3): the master key of `key_len`
 bytes from `password` and `salt` over `iterations` iterations. Keys derived
 from passwords are for storage applications only.

 Buffers: `password`, `password_len` readable bytes, at least 10; `salt`,
 `salt_len` readable bytes, at least 16; `key_out`, `key_len` writable bytes,
 14 to 16,320. `iterations` is at least 1,000.

 Gated on the service `PBKDF2-HMAC-SHA-512`.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when it is NULL with
   a non-zero length; `InvalidInput = 5` when its range runs past the top of
   the address space or its length exceeds `SIZE_MAX / 2`.
 - `InvalidInput = 5`: `key_out` shares a byte with `password` or `salt`.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   `PBKDF2-HMAC-SHA-512`.
 - `InvalidInput = 5`: `password_len` is below 10.
 - `InvalidInput = 5`: `salt_len` is below 16.
 - `InvalidInput = 5`: `iterations` is below 1,000.
 - `InvalidInput = 5`: `key_len` is below 14.
 - `OutputTooLong = 12`: `key_len` exceeds 16,320.
 - `NotOperational = 1`: the derivation fails, or the module leaves the
   operational state during the derivation or before the output is copied;
   `key_out` then holds zeros for its `key_len` bytes.

 Every refusal before the last leaves `key_out` untouched. The output is
 written only on success; the caller then owns it and zeroizes it.

 # Safety

 Each of `password` and `salt` must be NULL or valid for reads of its length,
 and `key_out` NULL or valid for writes of `key_len` bytes.
 */
int oxi_pbkdf2_hmac_sha512(const uint8_t *password,
                           uintptr_t password_len,
                           const uint8_t *salt,
                           uintptr_t salt_len,
                           uint32_t iterations,
                           uint8_t *key_out,
                           uintptr_t key_len);

/*
 The SP 800-108 Rev. 1 §4.1 KDF with HMAC-SHA-256, in counter mode, with a
 32-bit counter before the fixed data: `out_len` bytes derived from `key`
 with the fixed data `label || 0x00 || context || [L]_32`, `[L]_32` the
 output length in bits.

 Buffers: `key`, `key_len` readable bytes, at least 14; `label`, `label_len`
 readable bytes, with no 0x00 byte; `context`, `context_len` readable bytes;
 `out`, `out_len` writable bytes, 1 to 16,320.

 Gated on the service `KBKDF-HMAC-SHA-256`.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when it is NULL with
   a non-zero length; `InvalidInput = 5` when its range runs past the top of
   the address space or its length exceeds `SIZE_MAX / 2`.
 - `InvalidInput = 5`: `out` shares a byte with `key`, `label` or `context`.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   `KBKDF-HMAC-SHA-256`.
 - `InvalidInput = 5`: `key_len` is below 14.
 - `InvalidInput = 5`: `label` contains a 0x00 byte.
 - `InvalidInput = 5`: `out_len` is 0.
 - `OutputTooLong = 12`: `out_len` exceeds 16,320.
 - `NotOperational = 1`: the derivation fails, or the module leaves the
   operational state during the derivation or before the output is copied;
   `out` then holds zeros for its `out_len` bytes.

 Every refusal before the last leaves `out` untouched. The output is written
 only on success; the caller then owns it and zeroizes it.

 # Safety

 Each of `key`, `label` and `context` must be NULL or valid for reads of its
 length, and `out` NULL or valid for writes of `out_len` bytes.
 */
int oxi_kbkdf_counter_hmac_sha256(const uint8_t *key,
                                  uintptr_t key_len,
                                  const uint8_t *label,
                                  uintptr_t label_len,
                                  const uint8_t *context,
                                  uintptr_t context_len,
                                  uint8_t *out,
                                  uintptr_t out_len);

/*
 The SP 800-108 Rev. 1 §4.1 KDF with HMAC-SHA-384, in counter mode, with a
 32-bit counter before the fixed data: `out_len` bytes derived from `key`
 with the fixed data `label || 0x00 || context || [L]_32`, `[L]_32` the
 output length in bits.

 Buffers: `key`, `key_len` readable bytes, at least 14; `label`, `label_len`
 readable bytes, with no 0x00 byte; `context`, `context_len` readable bytes;
 `out`, `out_len` writable bytes, 1 to 16,320.

 Gated on the service `KBKDF-HMAC-SHA-384`.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when it is NULL with
   a non-zero length; `InvalidInput = 5` when its range runs past the top of
   the address space or its length exceeds `SIZE_MAX / 2`.
 - `InvalidInput = 5`: `out` shares a byte with `key`, `label` or `context`.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   `KBKDF-HMAC-SHA-384`.
 - `InvalidInput = 5`: `key_len` is below 14.
 - `InvalidInput = 5`: `label` contains a 0x00 byte.
 - `InvalidInput = 5`: `out_len` is 0.
 - `OutputTooLong = 12`: `out_len` exceeds 16,320.
 - `NotOperational = 1`: the derivation fails, or the module leaves the
   operational state during the derivation or before the output is copied;
   `out` then holds zeros for its `out_len` bytes.

 Every refusal before the last leaves `out` untouched. The output is written
 only on success; the caller then owns it and zeroizes it.

 # Safety

 Each of `key`, `label` and `context` must be NULL or valid for reads of its
 length, and `out` NULL or valid for writes of `out_len` bytes.
 */
int oxi_kbkdf_counter_hmac_sha384(const uint8_t *key,
                                  uintptr_t key_len,
                                  const uint8_t *label,
                                  uintptr_t label_len,
                                  const uint8_t *context,
                                  uintptr_t context_len,
                                  uint8_t *out,
                                  uintptr_t out_len);

/*
 The SP 800-108 Rev. 1 §4.1 KDF with HMAC-SHA-512, in counter mode, with a
 32-bit counter before the fixed data: `out_len` bytes derived from `key`
 with the fixed data `label || 0x00 || context || [L]_32`, `[L]_32` the
 output length in bits.

 Buffers: `key`, `key_len` readable bytes, at least 14; `label`, `label_len`
 readable bytes, with no 0x00 byte; `context`, `context_len` readable bytes;
 `out`, `out_len` writable bytes, 1 to 16,320.

 Gated on the service `KBKDF-HMAC-SHA-512`.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when it is NULL with
   a non-zero length; `InvalidInput = 5` when its range runs past the top of
   the address space or its length exceeds `SIZE_MAX / 2`.
 - `InvalidInput = 5`: `out` shares a byte with `key`, `label` or `context`.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   `KBKDF-HMAC-SHA-512`.
 - `InvalidInput = 5`: `key_len` is below 14.
 - `InvalidInput = 5`: `label` contains a 0x00 byte.
 - `InvalidInput = 5`: `out_len` is 0.
 - `OutputTooLong = 12`: `out_len` exceeds 16,320.
 - `NotOperational = 1`: the derivation fails, or the module leaves the
   operational state during the derivation or before the output is copied;
   `out` then holds zeros for its `out_len` bytes.

 Every refusal before the last leaves `out` untouched. The output is written
 only on success; the caller then owns it and zeroizes it.

 # Safety

 Each of `key`, `label` and `context` must be NULL or valid for reads of its
 length, and `out` NULL or valid for writes of `out_len` bytes.
 */
int oxi_kbkdf_counter_hmac_sha512(const uint8_t *key,
                                  uintptr_t key_len,
                                  const uint8_t *label,
                                  uintptr_t label_len,
                                  const uint8_t *context,
                                  uintptr_t context_len,
                                  uint8_t *out,
                                  uintptr_t out_len);

/*
 The SP 800-108 Rev. 1 §4.2 KDF with HMAC-SHA-256, in feedback mode, with no
 counter and the IV `K(0)`: `out_len` bytes derived from `key` with the fixed
 data `label || 0x00 || context || [L]_32`, `[L]_32` the output length in
 bits.

 Buffers: `key`, `key_len` readable bytes, at least 14; `iv`, `iv_len`
 readable bytes, exactly 32; `label`, `label_len` readable bytes, with no
 0x00 byte; `context`, `context_len` readable bytes; `out`, `out_len`
 writable bytes, 1 to 16,320.

 Gated on the service `KBKDF-HMAC-SHA-256`.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when it is NULL with
   a non-zero length; `InvalidInput = 5` when its range runs past the top of
   the address space or its length exceeds `SIZE_MAX / 2`.
 - `InvalidInput = 5`: `out` shares a byte with `key`, `iv`, `label` or
   `context`.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   `KBKDF-HMAC-SHA-256`.
 - `InvalidInput = 5`: `key_len` is below 14.
 - `InvalidInput = 5`: `iv_len` is not 32.
 - `InvalidInput = 5`: `label` contains a 0x00 byte.
 - `InvalidInput = 5`: `out_len` is 0.
 - `OutputTooLong = 12`: `out_len` exceeds 16,320.
 - `NotOperational = 1`: the derivation fails, or the module leaves the
   operational state during the derivation or before the output is copied;
   `out` then holds zeros for its `out_len` bytes.

 Every refusal before the last leaves `out` untouched. The output is written
 only on success; the caller then owns it and zeroizes it.

 # Safety

 Each of `key`, `iv`, `label` and `context` must be NULL or valid for reads
 of its length, and `out` NULL or valid for writes of `out_len` bytes.
 */
int oxi_kbkdf_feedback_hmac_sha256(const uint8_t *key,
                                   uintptr_t key_len,
                                   const uint8_t *iv,
                                   uintptr_t iv_len,
                                   const uint8_t *label,
                                   uintptr_t label_len,
                                   const uint8_t *context,
                                   uintptr_t context_len,
                                   uint8_t *out,
                                   uintptr_t out_len);

/*
 The SP 800-108 Rev. 1 §4.2 KDF with HMAC-SHA-384, in feedback mode, with no
 counter and the IV `K(0)`: `out_len` bytes derived from `key` with the fixed
 data `label || 0x00 || context || [L]_32`, `[L]_32` the output length in
 bits.

 Buffers: `key`, `key_len` readable bytes, at least 14; `iv`, `iv_len`
 readable bytes, exactly 48; `label`, `label_len` readable bytes, with no
 0x00 byte; `context`, `context_len` readable bytes; `out`, `out_len`
 writable bytes, 1 to 16,320.

 Gated on the service `KBKDF-HMAC-SHA-384`.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when it is NULL with
   a non-zero length; `InvalidInput = 5` when its range runs past the top of
   the address space or its length exceeds `SIZE_MAX / 2`.
 - `InvalidInput = 5`: `out` shares a byte with `key`, `iv`, `label` or
   `context`.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   `KBKDF-HMAC-SHA-384`.
 - `InvalidInput = 5`: `key_len` is below 14.
 - `InvalidInput = 5`: `iv_len` is not 48.
 - `InvalidInput = 5`: `label` contains a 0x00 byte.
 - `InvalidInput = 5`: `out_len` is 0.
 - `OutputTooLong = 12`: `out_len` exceeds 16,320.
 - `NotOperational = 1`: the derivation fails, or the module leaves the
   operational state during the derivation or before the output is copied;
   `out` then holds zeros for its `out_len` bytes.

 Every refusal before the last leaves `out` untouched. The output is written
 only on success; the caller then owns it and zeroizes it.

 # Safety

 Each of `key`, `iv`, `label` and `context` must be NULL or valid for reads
 of its length, and `out` NULL or valid for writes of `out_len` bytes.
 */
int oxi_kbkdf_feedback_hmac_sha384(const uint8_t *key,
                                   uintptr_t key_len,
                                   const uint8_t *iv,
                                   uintptr_t iv_len,
                                   const uint8_t *label,
                                   uintptr_t label_len,
                                   const uint8_t *context,
                                   uintptr_t context_len,
                                   uint8_t *out,
                                   uintptr_t out_len);

/*
 The SP 800-108 Rev. 1 §4.2 KDF with HMAC-SHA-512, in feedback mode, with no
 counter and the IV `K(0)`: `out_len` bytes derived from `key` with the fixed
 data `label || 0x00 || context || [L]_32`, `[L]_32` the output length in
 bits.

 Buffers: `key`, `key_len` readable bytes, at least 14; `iv`, `iv_len`
 readable bytes, exactly 64; `label`, `label_len` readable bytes, with no
 0x00 byte; `context`, `context_len` readable bytes; `out`, `out_len`
 writable bytes, 1 to 16,320.

 Gated on the service `KBKDF-HMAC-SHA-512`.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when it is NULL with
   a non-zero length; `InvalidInput = 5` when its range runs past the top of
   the address space or its length exceeds `SIZE_MAX / 2`.
 - `InvalidInput = 5`: `out` shares a byte with `key`, `iv`, `label` or
   `context`.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   `KBKDF-HMAC-SHA-512`.
 - `InvalidInput = 5`: `key_len` is below 14.
 - `InvalidInput = 5`: `iv_len` is not 64.
 - `InvalidInput = 5`: `label` contains a 0x00 byte.
 - `InvalidInput = 5`: `out_len` is 0.
 - `OutputTooLong = 12`: `out_len` exceeds 16,320.
 - `NotOperational = 1`: the derivation fails, or the module leaves the
   operational state during the derivation or before the output is copied;
   `out` then holds zeros for its `out_len` bytes.

 Every refusal before the last leaves `out` untouched. The output is written
 only on success; the caller then owns it and zeroizes it.

 # Safety

 Each of `key`, `iv`, `label` and `context` must be NULL or valid for reads
 of its length, and `out` NULL or valid for writes of `out_len` bytes.
 */
int oxi_kbkdf_feedback_hmac_sha512(const uint8_t *key,
                                   uintptr_t key_len,
                                   const uint8_t *iv,
                                   uintptr_t iv_len,
                                   const uint8_t *label,
                                   uintptr_t label_len,
                                   const uint8_t *context,
                                   uintptr_t context_len,
                                   uint8_t *out,
                                   uintptr_t out_len);

/*
 The SP 800-108 Rev. 1 §4.3 KDF with HMAC-SHA-256, in double-pipeline mode,
 with no counter: `out_len` bytes derived from `key` with the fixed data
 `label || 0x00 || context || [L]_32`, `[L]_32` the output length in bits.

 Buffers: `key`, `key_len` readable bytes, at least 14; `label`, `label_len`
 readable bytes, with no 0x00 byte; `context`, `context_len` readable bytes;
 `out`, `out_len` writable bytes, 1 to 16,320.

 Gated on the service `KBKDF-HMAC-SHA-256`.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when it is NULL with
   a non-zero length; `InvalidInput = 5` when its range runs past the top of
   the address space or its length exceeds `SIZE_MAX / 2`.
 - `InvalidInput = 5`: `out` shares a byte with `key`, `label` or `context`.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   `KBKDF-HMAC-SHA-256`.
 - `InvalidInput = 5`: `key_len` is below 14.
 - `InvalidInput = 5`: `label` contains a 0x00 byte.
 - `InvalidInput = 5`: `out_len` is 0.
 - `OutputTooLong = 12`: `out_len` exceeds 16,320.
 - `NotOperational = 1`: the derivation fails, or the module leaves the
   operational state during the derivation or before the output is copied;
   `out` then holds zeros for its `out_len` bytes.

 Every refusal before the last leaves `out` untouched. The output is written
 only on success; the caller then owns it and zeroizes it.

 # Safety

 Each of `key`, `label` and `context` must be NULL or valid for reads of its
 length, and `out` NULL or valid for writes of `out_len` bytes.
 */
int oxi_kbkdf_double_pipeline_hmac_sha256(const uint8_t *key,
                                          uintptr_t key_len,
                                          const uint8_t *label,
                                          uintptr_t label_len,
                                          const uint8_t *context,
                                          uintptr_t context_len,
                                          uint8_t *out,
                                          uintptr_t out_len);

/*
 The SP 800-108 Rev. 1 §4.3 KDF with HMAC-SHA-384, in double-pipeline mode,
 with no counter: `out_len` bytes derived from `key` with the fixed data
 `label || 0x00 || context || [L]_32`, `[L]_32` the output length in bits.

 Buffers: `key`, `key_len` readable bytes, at least 14; `label`, `label_len`
 readable bytes, with no 0x00 byte; `context`, `context_len` readable bytes;
 `out`, `out_len` writable bytes, 1 to 16,320.

 Gated on the service `KBKDF-HMAC-SHA-384`.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when it is NULL with
   a non-zero length; `InvalidInput = 5` when its range runs past the top of
   the address space or its length exceeds `SIZE_MAX / 2`.
 - `InvalidInput = 5`: `out` shares a byte with `key`, `label` or `context`.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   `KBKDF-HMAC-SHA-384`.
 - `InvalidInput = 5`: `key_len` is below 14.
 - `InvalidInput = 5`: `label` contains a 0x00 byte.
 - `InvalidInput = 5`: `out_len` is 0.
 - `OutputTooLong = 12`: `out_len` exceeds 16,320.
 - `NotOperational = 1`: the derivation fails, or the module leaves the
   operational state during the derivation or before the output is copied;
   `out` then holds zeros for its `out_len` bytes.

 Every refusal before the last leaves `out` untouched. The output is written
 only on success; the caller then owns it and zeroizes it.

 # Safety

 Each of `key`, `label` and `context` must be NULL or valid for reads of its
 length, and `out` NULL or valid for writes of `out_len` bytes.
 */
int oxi_kbkdf_double_pipeline_hmac_sha384(const uint8_t *key,
                                          uintptr_t key_len,
                                          const uint8_t *label,
                                          uintptr_t label_len,
                                          const uint8_t *context,
                                          uintptr_t context_len,
                                          uint8_t *out,
                                          uintptr_t out_len);

/*
 The SP 800-108 Rev. 1 §4.3 KDF with HMAC-SHA-512, in double-pipeline mode,
 with no counter: `out_len` bytes derived from `key` with the fixed data
 `label || 0x00 || context || [L]_32`, `[L]_32` the output length in bits.

 Buffers: `key`, `key_len` readable bytes, at least 14; `label`, `label_len`
 readable bytes, with no 0x00 byte; `context`, `context_len` readable bytes;
 `out`, `out_len` writable bytes, 1 to 16,320.

 Gated on the service `KBKDF-HMAC-SHA-512`.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when it is NULL with
   a non-zero length; `InvalidInput = 5` when its range runs past the top of
   the address space or its length exceeds `SIZE_MAX / 2`.
 - `InvalidInput = 5`: `out` shares a byte with `key`, `label` or `context`.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   `KBKDF-HMAC-SHA-512`.
 - `InvalidInput = 5`: `key_len` is below 14.
 - `InvalidInput = 5`: `label` contains a 0x00 byte.
 - `InvalidInput = 5`: `out_len` is 0.
 - `OutputTooLong = 12`: `out_len` exceeds 16,320.
 - `NotOperational = 1`: the derivation fails, or the module leaves the
   operational state during the derivation or before the output is copied;
   `out` then holds zeros for its `out_len` bytes.

 Every refusal before the last leaves `out` untouched. The output is written
 only on success; the caller then owns it and zeroizes it.

 # Safety

 Each of `key`, `label` and `context` must be NULL or valid for reads of its
 length, and `out` NULL or valid for writes of `out_len` bytes.
 */
int oxi_kbkdf_double_pipeline_hmac_sha512(const uint8_t *key,
                                          uintptr_t key_len,
                                          const uint8_t *label,
                                          uintptr_t label_len,
                                          const uint8_t *context,
                                          uintptr_t context_len,
                                          uint8_t *out,
                                          uintptr_t out_len);

/*
 The TLS 1.2 extended master secret with HMAC-SHA-256 (RFC 7627 §4):
 `PRF(pre_master_secret, "extended master secret", session_hash)[0..47]`,
 with the PRF of RFC 5246 §5 over HMAC-SHA-256.

 Buffers: `pre_master_secret`, `pre_master_secret_len` readable bytes, at
 least 14; `session_hash`, 32 readable bytes, the SHA-256 hash of the
 handshake messages (RFC 7627 §3); `master_secret_out`, 48 writable bytes.

 After a finite-field Diffie-Hellman agreement, `pre_master_secret` is the
 shared secret without its leading zero bytes, which the caller strips
 (RFC 5246 §8.1.2). After ECDH it is the whole shared secret (RFC 8422
 §5.10).

 Gated on the service `TLS 1.2 KDF (HMAC-SHA-256)`.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when
   `session_hash` or `master_secret_out` is NULL, or `pre_master_secret`
   is NULL with a non-zero length; `InvalidInput = 5` when its range runs
   past the top of the address space or `pre_master_secret_len` exceeds
   `SIZE_MAX / 2`.
 - `InvalidInput = 5`: `master_secret_out` shares a byte with
   `pre_master_secret` or `session_hash`.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   `TLS 1.2 KDF (HMAC-SHA-256)`.
 - `InvalidInput = 5`: `pre_master_secret_len` is below 14 (SP 800-131A
   Rev. 2, Table 9), 0 with `pre_master_secret` NULL included.
 - `NotOperational = 1`: the module leaves the operational state during
   the derivation or before the master secret is copied;
   `master_secret_out` then holds zeros for its 48 bytes.

 Every refusal before the last leaves `master_secret_out` untouched. The
 master secret is written only on success; the caller then owns it and
 zeroizes it when the session no longer needs it.

 # Safety

 `session_hash` must be NULL or point to exactly 32 readable bytes, and
 `master_secret_out` NULL or point to exactly 48 writable bytes: the
 function has no length to check them against, so this is the caller's
 obligation.
 `pre_master_secret` must be NULL or valid for reads of
 `pre_master_secret_len` bytes.
 */
int oxi_tls12_extended_master_secret_sha256(const uint8_t *pre_master_secret,
                                            uintptr_t pre_master_secret_len,
                                            const uint8_t *session_hash,
                                            uint8_t *master_secret_out);

/*
 The TLS 1.2 extended master secret with HMAC-SHA-384 (RFC 7627 §4):
 `PRF(pre_master_secret, "extended master secret", session_hash)[0..47]`,
 with the PRF of RFC 5246 §5 over HMAC-SHA-384.

 Buffers: `pre_master_secret`, `pre_master_secret_len` readable bytes, at
 least 14; `session_hash`, 48 readable bytes, the SHA-384 hash of the
 handshake messages (RFC 7627 §3); `master_secret_out`, 48 writable bytes.

 After a finite-field Diffie-Hellman agreement, `pre_master_secret` is the
 shared secret without its leading zero bytes, which the caller strips
 (RFC 5246 §8.1.2). After ECDH it is the whole shared secret (RFC 8422
 §5.10).

 Gated on the service `TLS 1.2 KDF (HMAC-SHA-384)`.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when
   `session_hash` or `master_secret_out` is NULL, or `pre_master_secret`
   is NULL with a non-zero length; `InvalidInput = 5` when its range runs
   past the top of the address space or `pre_master_secret_len` exceeds
   `SIZE_MAX / 2`.
 - `InvalidInput = 5`: `master_secret_out` shares a byte with
   `pre_master_secret` or `session_hash`.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   `TLS 1.2 KDF (HMAC-SHA-384)`.
 - `InvalidInput = 5`: `pre_master_secret_len` is below 14 (SP 800-131A
   Rev. 2, Table 9), 0 with `pre_master_secret` NULL included.
 - `NotOperational = 1`: the module leaves the operational state during
   the derivation or before the master secret is copied;
   `master_secret_out` then holds zeros for its 48 bytes.

 Every refusal before the last leaves `master_secret_out` untouched. The
 master secret is written only on success; the caller then owns it and
 zeroizes it when the session no longer needs it.

 # Safety

 `session_hash` must be NULL or point to exactly 48 readable bytes, and
 `master_secret_out` NULL or point to exactly 48 writable bytes: the
 function has no length to check them against, so this is the caller's
 obligation.
 `pre_master_secret` must be NULL or valid for reads of
 `pre_master_secret_len` bytes.
 */
int oxi_tls12_extended_master_secret_sha384(const uint8_t *pre_master_secret,
                                            uintptr_t pre_master_secret_len,
                                            const uint8_t *session_hash,
                                            uint8_t *master_secret_out);

/*
 The TLS 1.2 extended master secret with HMAC-SHA-512 (RFC 7627 §4):
 `PRF(pre_master_secret, "extended master secret", session_hash)[0..47]`,
 with the PRF of RFC 5246 §5 over HMAC-SHA-512.

 Buffers: `pre_master_secret`, `pre_master_secret_len` readable bytes, at
 least 14; `session_hash`, 64 readable bytes, the SHA-512 hash of the
 handshake messages (RFC 7627 §3); `master_secret_out`, 48 writable bytes.

 After a finite-field Diffie-Hellman agreement, `pre_master_secret` is the
 shared secret without its leading zero bytes, which the caller strips
 (RFC 5246 §8.1.2). After ECDH it is the whole shared secret (RFC 8422
 §5.10).

 Gated on the service `TLS 1.2 KDF (HMAC-SHA-512)`.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when
   `session_hash` or `master_secret_out` is NULL, or `pre_master_secret`
   is NULL with a non-zero length; `InvalidInput = 5` when its range runs
   past the top of the address space or `pre_master_secret_len` exceeds
   `SIZE_MAX / 2`.
 - `InvalidInput = 5`: `master_secret_out` shares a byte with
   `pre_master_secret` or `session_hash`.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   `TLS 1.2 KDF (HMAC-SHA-512)`.
 - `InvalidInput = 5`: `pre_master_secret_len` is below 14 (SP 800-131A
   Rev. 2, Table 9), 0 with `pre_master_secret` NULL included.
 - `NotOperational = 1`: the module leaves the operational state during
   the derivation or before the master secret is copied;
   `master_secret_out` then holds zeros for its 48 bytes.

 Every refusal before the last leaves `master_secret_out` untouched. The
 master secret is written only on success; the caller then owns it and
 zeroizes it when the session no longer needs it.

 # Safety

 `session_hash` must be NULL or point to exactly 64 readable bytes, and
 `master_secret_out` NULL or point to exactly 48 writable bytes: the
 function has no length to check them against, so this is the caller's
 obligation.
 `pre_master_secret` must be NULL or valid for reads of
 `pre_master_secret_len` bytes.
 */
int oxi_tls12_extended_master_secret_sha512(const uint8_t *pre_master_secret,
                                            uintptr_t pre_master_secret_len,
                                            const uint8_t *session_hash,
                                            uint8_t *master_secret_out);

/*
 The TLS 1.2 key block with HMAC-SHA-256 (RFC 5246 §6.3):
 `PRF(master_secret, "key expansion", server_random || client_random)`,
 with the PRF of RFC 5246 §5 over HMAC-SHA-256, cut to `key_block_len`
 bytes, which the caller divides into the session's MAC keys, encryption
 keys and IVs.

 Buffers: `master_secret`, 48 readable bytes; `server_random` and
 `client_random`, 32 readable bytes each; `key_block_out`,
 `key_block_len` writable bytes, 1 to 256.

 Gated on the service `TLS 1.2 KDF (HMAC-SHA-256)`.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when
   `master_secret`, `server_random` or `client_random` is NULL, or
   `key_block_out` is NULL with a non-zero length; `InvalidInput = 5` when
   its range runs past the top of the address space or `key_block_len`
   exceeds `SIZE_MAX / 2`.
 - `InvalidInput = 5`: `key_block_out` shares a byte with
   `master_secret`, `server_random` or `client_random`.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   `TLS 1.2 KDF (HMAC-SHA-256)`.
 - `InvalidInput = 5`: `key_block_len` is 0, whether or not
   `key_block_out` is NULL.
 - `OutputTooLong = 12`: `key_block_len` exceeds 256.
 - `NotOperational = 1`: the module leaves the operational state during
   the derivation or before the key block is copied; `key_block_out` then
   holds zeros for its `key_block_len` bytes.

 Every refusal before the last leaves `key_block_out` untouched. The key
 block is written only on success. A failed call leaves `master_secret`
 as the caller passed it.

 # Safety

 `master_secret` must be NULL or point to exactly 48 readable bytes, and
 each of `server_random` and `client_random` be NULL or point to exactly
 32 readable bytes: the function has no length to check them against, so
 this is the caller's obligation. `key_block_out` must be NULL or valid for
 writes of `key_block_len` bytes.
 */
int oxi_tls12_key_expansion_sha256(const uint8_t *master_secret,
                                   const uint8_t *server_random,
                                   const uint8_t *client_random,
                                   uint8_t *key_block_out,
                                   uintptr_t key_block_len);

/*
 The TLS 1.2 key block with HMAC-SHA-384 (RFC 5246 §6.3):
 `PRF(master_secret, "key expansion", server_random || client_random)`,
 with the PRF of RFC 5246 §5 over HMAC-SHA-384, cut to `key_block_len`
 bytes, which the caller divides into the session's MAC keys, encryption
 keys and IVs.

 Buffers: `master_secret`, 48 readable bytes; `server_random` and
 `client_random`, 32 readable bytes each; `key_block_out`,
 `key_block_len` writable bytes, 1 to 256.

 Gated on the service `TLS 1.2 KDF (HMAC-SHA-384)`.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when
   `master_secret`, `server_random` or `client_random` is NULL, or
   `key_block_out` is NULL with a non-zero length; `InvalidInput = 5` when
   its range runs past the top of the address space or `key_block_len`
   exceeds `SIZE_MAX / 2`.
 - `InvalidInput = 5`: `key_block_out` shares a byte with
   `master_secret`, `server_random` or `client_random`.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   `TLS 1.2 KDF (HMAC-SHA-384)`.
 - `InvalidInput = 5`: `key_block_len` is 0, whether or not
   `key_block_out` is NULL.
 - `OutputTooLong = 12`: `key_block_len` exceeds 256.
 - `NotOperational = 1`: the module leaves the operational state during
   the derivation or before the key block is copied; `key_block_out` then
   holds zeros for its `key_block_len` bytes.

 Every refusal before the last leaves `key_block_out` untouched. The key
 block is written only on success. A failed call leaves `master_secret`
 as the caller passed it.

 # Safety

 `master_secret` must be NULL or point to exactly 48 readable bytes, and
 each of `server_random` and `client_random` be NULL or point to exactly
 32 readable bytes: the function has no length to check them against, so
 this is the caller's obligation. `key_block_out` must be NULL or valid for
 writes of `key_block_len` bytes.
 */
int oxi_tls12_key_expansion_sha384(const uint8_t *master_secret,
                                   const uint8_t *server_random,
                                   const uint8_t *client_random,
                                   uint8_t *key_block_out,
                                   uintptr_t key_block_len);

/*
 The TLS 1.2 key block with HMAC-SHA-512 (RFC 5246 §6.3):
 `PRF(master_secret, "key expansion", server_random || client_random)`,
 with the PRF of RFC 5246 §5 over HMAC-SHA-512, cut to `key_block_len`
 bytes, which the caller divides into the session's MAC keys, encryption
 keys and IVs.

 Buffers: `master_secret`, 48 readable bytes; `server_random` and
 `client_random`, 32 readable bytes each; `key_block_out`,
 `key_block_len` writable bytes, 1 to 256.

 Gated on the service `TLS 1.2 KDF (HMAC-SHA-512)`.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when
   `master_secret`, `server_random` or `client_random` is NULL, or
   `key_block_out` is NULL with a non-zero length; `InvalidInput = 5` when
   its range runs past the top of the address space or `key_block_len`
   exceeds `SIZE_MAX / 2`.
 - `InvalidInput = 5`: `key_block_out` shares a byte with
   `master_secret`, `server_random` or `client_random`.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   `TLS 1.2 KDF (HMAC-SHA-512)`.
 - `InvalidInput = 5`: `key_block_len` is 0, whether or not
   `key_block_out` is NULL.
 - `OutputTooLong = 12`: `key_block_len` exceeds 256.
 - `NotOperational = 1`: the module leaves the operational state during
   the derivation or before the key block is copied; `key_block_out` then
   holds zeros for its `key_block_len` bytes.

 Every refusal before the last leaves `key_block_out` untouched. The key
 block is written only on success. A failed call leaves `master_secret`
 as the caller passed it.

 # Safety

 `master_secret` must be NULL or point to exactly 48 readable bytes, and
 each of `server_random` and `client_random` be NULL or point to exactly
 32 readable bytes: the function has no length to check them against, so
 this is the caller's obligation. `key_block_out` must be NULL or valid for
 writes of `key_block_len` bytes.
 */
int oxi_tls12_key_expansion_sha512(const uint8_t *master_secret,
                                   const uint8_t *server_random,
                                   const uint8_t *client_random,
                                   uint8_t *key_block_out,
                                   uintptr_t key_block_len);

/*
 Run HKDF-Expand-Label per RFC 8446 §7.1 with HMAC-SHA-256.

 Builds the HkdfLabel wire structure
 `length || "tls13 " + label || context` and runs HKDF-Expand
 (RFC 5869 §2.3) to fill `out` with `out_len` bytes.

 Buffers: `secret_ptr`, `secret_len` readable bytes, at least 32;
 `label_ptr`, `label_len` readable bytes, 1 to 249; `context_ptr`,
 `context_len` readable bytes, at most 255; `out`, `out_len` writable
 bytes, 1 to 8,160 (255 × 32).

 Gated on the service `TLS 1.3 KDF (HMAC-SHA-256)`.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when it is NULL
   with a non-zero length; `InvalidInput = 5` when its range runs past the
   top of the address space or its length exceeds `SIZE_MAX / 2`.
 - `InvalidInput = 5`: `out` shares a byte with the secret, the label or
   the context.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   `TLS 1.3 KDF (HMAC-SHA-256)`.
 - `InvalidInput = 5`: `secret_len` is below 32 (RFC 5869 §2.3).
 - `InvalidInput = 5`: the label is empty or longer than 249 bytes, or the
   context is longer than 255 bytes (RFC 8446 §7.1).
 - `InvalidInput = 5`: `out_len` is 0.
 - `OutputTooLong = 12`: `out_len` exceeds 8,160 (RFC 5869 §2.3).
 - `NotOperational = 1`: the derivation fails, or the module leaves the
   operational state during the derivation or before the output is copied;
   `out` then holds zeros for its `out_len` bytes.

 Every refusal before the last leaves `out` untouched. The output is
 written only on success; the caller then owns it and zeroizes it.

 # Safety

 Each pointer must be NULL or valid for its length: reads of `secret_len`,
 `label_len` and `context_len` bytes, writes of `out_len` bytes.
 */
int oxi_tls13_hkdf_expand_label_sha256(const uint8_t *secret_ptr,
                                       uintptr_t secret_len,
                                       const uint8_t *label_ptr,
                                       uintptr_t label_len,
                                       const uint8_t *context_ptr,
                                       uintptr_t context_len,
                                       uint8_t *out,
                                       uintptr_t out_len);

/*
 Run HKDF-Expand-Label per RFC 8446 §7.1 with HMAC-SHA-384.

 Builds the HkdfLabel wire structure
 `length || "tls13 " + label || context` and runs HKDF-Expand
 (RFC 5869 §2.3) to fill `out` with `out_len` bytes.

 Buffers: `secret_ptr`, `secret_len` readable bytes, at least 48;
 `label_ptr`, `label_len` readable bytes, 1 to 249; `context_ptr`,
 `context_len` readable bytes, at most 255; `out`, `out_len` writable
 bytes, 1 to 12,240 (255 × 48).

 Gated on the service `TLS 1.3 KDF (HMAC-SHA-384)`.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when it is NULL
   with a non-zero length; `InvalidInput = 5` when its range runs past the
   top of the address space or its length exceeds `SIZE_MAX / 2`.
 - `InvalidInput = 5`: `out` shares a byte with the secret, the label or
   the context.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   `TLS 1.3 KDF (HMAC-SHA-384)`.
 - `InvalidInput = 5`: `secret_len` is below 48 (RFC 5869 §2.3).
 - `InvalidInput = 5`: the label is empty or longer than 249 bytes, or the
   context is longer than 255 bytes (RFC 8446 §7.1).
 - `InvalidInput = 5`: `out_len` is 0.
 - `OutputTooLong = 12`: `out_len` exceeds 12,240 (RFC 5869 §2.3).
 - `NotOperational = 1`: the derivation fails, or the module leaves the
   operational state during the derivation or before the output is copied;
   `out` then holds zeros for its `out_len` bytes.

 Every refusal before the last leaves `out` untouched. The output is
 written only on success; the caller then owns it and zeroizes it.

 # Safety

 Each pointer must be NULL or valid for its length: reads of `secret_len`,
 `label_len` and `context_len` bytes, writes of `out_len` bytes.
 */
int oxi_tls13_hkdf_expand_label_sha384(const uint8_t *secret_ptr,
                                       uintptr_t secret_len,
                                       const uint8_t *label_ptr,
                                       uintptr_t label_len,
                                       const uint8_t *context_ptr,
                                       uintptr_t context_len,
                                       uint8_t *out,
                                       uintptr_t out_len);

/*
 Run Derive-Secret per RFC 8446 §7.1 with HMAC-SHA-256.

 Equivalent to `HKDF-Expand-Label(secret, label, transcript_hash,
 Hash.length)`. The caller computes `Hash(messages)` (the running
 transcript hash) and passes it as `transcript_hash`.

 Buffers: `secret_ptr`, `secret_len` readable bytes, at least 32;
 `label_ptr`, `label_len` readable bytes, 1 to 249; `transcript_hash_ptr`,
 `transcript_hash_len` readable bytes, exactly 32; `out`, `out_len`
 writable bytes, exactly 32.

 Gated on the service `TLS 1.3 KDF (HMAC-SHA-256)`.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when it is NULL
   with a non-zero length; `InvalidInput = 5` when its range runs past the
   top of the address space or its length exceeds `SIZE_MAX / 2`.
 - `InvalidInput = 5`: `out` shares a byte with the secret, the label or
   the transcript hash.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   `TLS 1.3 KDF (HMAC-SHA-256)`.
 - `InvalidInput = 5`: `secret_len` is below 32 (RFC 5869 §2.3).
 - `InvalidInput = 5`: the label is empty or longer than 249 bytes, or
   `transcript_hash_len` is not 32, `Hash.length` (RFC 8446 §7.1).
 - `InvalidInput = 5`: `out_len` is not 32, `Hash.length`, 0 included
   (RFC 8446 §7.1).
 - `NotOperational = 1`: the derivation fails, or the module leaves the
   operational state during the derivation or before the output is copied;
   `out` then holds zeros for its `out_len` bytes.

 Every refusal before the last leaves `out` untouched. The output is
 written only on success; the caller then owns it and zeroizes it.

 # Safety

 Each pointer must be NULL or valid for its length: reads of `secret_len`,
 `label_len` and `transcript_hash_len` bytes, writes of `out_len` bytes.
 */
int oxi_tls13_derive_secret_sha256(const uint8_t *secret_ptr,
                                   uintptr_t secret_len,
                                   const uint8_t *label_ptr,
                                   uintptr_t label_len,
                                   const uint8_t *transcript_hash_ptr,
                                   uintptr_t transcript_hash_len,
                                   uint8_t *out,
                                   uintptr_t out_len);

/*
 Run Derive-Secret per RFC 8446 §7.1 with HMAC-SHA-384.

 Equivalent to `HKDF-Expand-Label(secret, label, transcript_hash,
 Hash.length)`. The caller computes `Hash(messages)` (the running
 transcript hash) and passes it as `transcript_hash`.

 Buffers: `secret_ptr`, `secret_len` readable bytes, at least 48;
 `label_ptr`, `label_len` readable bytes, 1 to 249; `transcript_hash_ptr`,
 `transcript_hash_len` readable bytes, exactly 48; `out`, `out_len`
 writable bytes, exactly 48.

 Gated on the service `TLS 1.3 KDF (HMAC-SHA-384)`.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when it is NULL
   with a non-zero length; `InvalidInput = 5` when its range runs past the
   top of the address space or its length exceeds `SIZE_MAX / 2`.
 - `InvalidInput = 5`: `out` shares a byte with the secret, the label or
   the transcript hash.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   `TLS 1.3 KDF (HMAC-SHA-384)`.
 - `InvalidInput = 5`: `secret_len` is below 48 (RFC 5869 §2.3).
 - `InvalidInput = 5`: the label is empty or longer than 249 bytes, or
   `transcript_hash_len` is not 48, `Hash.length` (RFC 8446 §7.1).
 - `InvalidInput = 5`: `out_len` is not 48, `Hash.length`, 0 included
   (RFC 8446 §7.1).
 - `NotOperational = 1`: the derivation fails, or the module leaves the
   operational state during the derivation or before the output is copied;
   `out` then holds zeros for its `out_len` bytes.

 Every refusal before the last leaves `out` untouched. The output is
 written only on success; the caller then owns it and zeroizes it.

 # Safety

 Each pointer must be NULL or valid for its length: reads of `secret_len`,
 `label_len` and `transcript_hash_len` bytes, writes of `out_len` bytes.
 */
int oxi_tls13_derive_secret_sha384(const uint8_t *secret_ptr,
                                   uintptr_t secret_len,
                                   const uint8_t *label_ptr,
                                   uintptr_t label_len,
                                   const uint8_t *transcript_hash_ptr,
                                   uintptr_t transcript_hash_len,
                                   uint8_t *out,
                                   uintptr_t out_len);

/*
 Derive the Ed25519 public key from a 32-byte seed (RFC 8032 §5.1.5).

 Reads exactly 32 bytes from `seed_ptr`. Writes the 32-byte
 compressed-Edwards-point public key into `public_key_out`. The same
 seed gives the same public key; nothing is drawn.

 Returns `Ok = 0` on success, `NullPointer = 10` if a pointer is NULL,
 `NotOperational = 1` when the module is not operational, or
 `AlgorithmRestricted = 6` when the active profile does not admit
 Ed25519 key generation.

 Deprecated, with no replacement in this ABI. FIPS 186-5 §A.2.3 obtains
 the seed from an approved DRBG, and this function cannot check where a
 caller's seed came from. It is removed at ABI 5, the next ABI number.

 # Safety

 Each non-NULL pointer must be valid: `seed_ptr` for reads of 32 bytes and
 `public_key_out` for writes of 32 bytes.
 */
int oxi_ed25519_keygen(const uint8_t *seed_ptr, uint8_t *public_key_out);

/*
 Sign `msg` with Ed25519 using the 32-byte seed (RFC 8032 §5.1.6).

 Reads exactly 32 bytes from `seed_ptr`. Writes 64 bytes
 (`R(32) || S(32)`) into `sig_out`. Signing is deterministic: the
 nonce is derived from the secret and the message (RFC 8032 §5.1.6), so
 the same `(seed, msg)` gives the same signature.

 Returns `Ok = 0` on success, `NullPointer = 10` if `seed_ptr` or
 `sig_out` is NULL or `msg_ptr` is NULL with a non-zero `msg_len`,
 `InvalidInput = 5` if `msg_len` exceeds `PTRDIFF_MAX`,
 `NotOperational = 1` when the module is not operational, or
 `AlgorithmRestricted = 6` when the active profile does not admit Ed25519
 signing.

 # Safety

 Each non-NULL pointer must be valid: `seed_ptr` for reads of 32 bytes,
 `msg_ptr` of `msg_len` bytes, and `sig_out` for writes of 64 bytes.
 */
int oxi_ed25519_sign(const uint8_t *seed_ptr,
                     const uint8_t *msg_ptr,
                     uintptr_t msg_len,
                     uint8_t *sig_out);

/*
 Verify an Ed25519 signature over `msg` (RFC 8032 §5.1.7).

 Reads exactly 32 bytes from `public_key_ptr` and exactly 64 bytes
 from `sig_ptr`.

 Returns `Ok = 0` for a valid signature, `TagMismatch = 22` for any
 verification failure (an invalid public key or a malformed signature
 included), `NullPointer = 10` if `public_key_ptr` or `sig_ptr` is NULL
 or `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput = 5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational = 1` when the module is
 not operational, or `AlgorithmRestricted = 6` when the active profile
 does not admit the service.

 # Safety

 Each non-NULL pointer must be valid for reads: `public_key_ptr` of 32
 bytes, `msg_ptr` of `msg_len` bytes and `sig_ptr` of 64 bytes.
 */
int oxi_ed25519_verify(const uint8_t *public_key_ptr,
                       const uint8_t *msg_ptr,
                       uintptr_t msg_len,
                       const uint8_t *sig_ptr);

/*
 Retired: computes nothing. Its signature takes a P-256 private key as
 bytes.

 Returns the first of, in this order:
 - `NullPointer = 10`: a pointer is NULL.
 - `InvalidInput = 5`: a range runs past the end of the address space, or
   the 32 bytes at `shared_secret_out` overlap the 32 at `d_ptr` or the 65
   at `peer_public_key_ptr`.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: every other call, under every profile. From
   this function the code means that the function is retired.

 `shared_secret_out` is never written.

 Deprecated: use [`oxi_ecdh_p256_private_key_shared_secret`], whose key
 handle keeps the private key inside the library and serves one
 computation. It is removed at ABI 5, the next ABI number.

 # Safety

 None: no pointer is read or written.
 */
int oxi_ecdh_p256_compute_shared_secret(const uint8_t *d_ptr,
                                        const uint8_t *peer_public_key_ptr,
                                        uint8_t *shared_secret_out);

/*
 Retired: computes nothing. Its signature takes a P-384 private key as
 bytes.

 Returns the first of, in this order:
 - `NullPointer = 10`: a pointer is NULL.
 - `InvalidInput = 5`: a range runs past the end of the address space, or
   the 48 bytes at `shared_secret_out` overlap the 48 at `d_ptr` or the 97
   at `peer_public_key_ptr`.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: every other call, under every profile. From
   this function the code means that the function is retired.

 `shared_secret_out` is never written.

 Deprecated: use [`oxi_ecdh_p384_private_key_shared_secret`], whose key
 handle keeps the private key inside the library and serves one
 computation. It is removed at ABI 5, the next ABI number.

 # Safety

 None: no pointer is read or written.
 */
int oxi_ecdh_p384_compute_shared_secret(const uint8_t *d_ptr,
                                        const uint8_t *peer_public_key_ptr,
                                        uint8_t *shared_secret_out);

/*
 Retired: generates nothing. Its signature returns a P-256 private key to
 the caller as bytes.

 Returns the first of, in this order:
 - `NullPointer = 10`: a pointer is NULL.
 - `InvalidInput = 5`: a range runs past the end of the address space, or
   two of the DRBG handle, the 32 bytes at `private_out` and the 65 at
   `public_out` overlap.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: every other call, under every profile and in
   whatever state the DRBG is. From this function the code means that the
   function is retired.

 Neither output is ever written, and the DRBG is not used.

 Deprecated: use [`oxi_ecdh_p256_private_key_new_generate_rbg`], which
 keeps the private key in a handle inside the library. It is removed at
 ABI 5, the next ABI number.

 # Safety

 None: no pointer is read or written.
 */
int oxi_ecdh_p256_generate_keypair(OxiHmacDrbgSha256 *drbg,
                                   uint8_t *private_out,
                                   uint8_t *public_out);

/*
 Retired: generates nothing. Its signature returns a P-384 private key to
 the caller as bytes.

 Returns the first of, in this order:
 - `NullPointer = 10`: a pointer is NULL.
 - `InvalidInput = 5`: a range runs past the end of the address space, or
   two of the DRBG handle, the 48 bytes at `private_out` and the 97 at
   `public_out` overlap.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: every other call, under every profile and in
   whatever state the DRBG is. From this function the code means that the
   function is retired.

 Neither output is ever written, and the DRBG is not used.

 Deprecated: use [`oxi_ecdh_p384_private_key_new_generate_rbg`], which
 keeps the private key in a handle inside the library. It is removed at
 ABI 5, the next ABI number.

 # Safety

 None: no pointer is read or written.
 */
int oxi_ecdh_p384_generate_keypair(OxiHmacDrbgSha256 *drbg,
                                   uint8_t *private_out,
                                   uint8_t *public_out);

/*
 Compute the SP 800-56Ar3 §5.7.1.1 finite-field DH shared secret
 over RFC 3526 Group 15 (3072-bit safe prime): `Z = y^x mod p`.

 Reads exactly 384 bytes from `x_ptr` (the caller's private key,
 big-endian, in `[1, q − 1]` where `q = (p − 1) / 2`) and exactly
 384 bytes from `peer_public_key_ptr` (the peer's public key, big-
 endian, in `[2, p − 2]`). Writes 384 bytes (the raw shared
 secret `Z`) into `shared_secret_out`.

 The shared secret is the **raw** FFC-DH output.

 The caller MUST protect `Z` as a secret key, but MUST NOT use it directly
 as one: it MUST derive keys from `Z` with a key-derivation method that
 SP 800-56C Rev. 2 approves. The module offers two. Its one-call HKDF is
 the §5 two-step KDF, with HMAC as the extraction MAC. Its TLS 1.2 KDF, an
 SP 800-135 Rev. 1 method that SP 800-56C Rev. 2 §6 approves, takes as the
 pre-master secret `Z` without its leading zero bytes, which the caller
 strips (RFC 5246 §8.1.2). The SP 800-108 KBKDF does not extract from
 `Z`: it expands from a key-derivation key, which SP 800-108 Rev. 1 §4
 requires to be a cryptographic key.

 The peer public key undergoes SP 800-56Ar3 §5.6.2.3.2 partial
 validation (`2 ≤ y ≤ p − 2`). Returns `Ok = 0` on success,
 `NullPointer = 10` if a pointer is NULL, `InvalidInput = 5` if the peer
 key fails that validation, `x` is outside `[1, q − 1]` or the shared
 secret is 0 or 1 (SP 800-56Ar3 §5.7.1.1 step 2, whose third value,
 `p − 1`, no accepted `x` and `y` give), `NotOperational = 1`
 when the module is not operational, or `AlgorithmRestricted = 6` when
 the active profile does not admit the service.

 # Safety

 Each non-NULL pointer must be valid: `x_ptr` and `peer_public_key_ptr`
 for reads of 384 bytes and `shared_secret_out` for writes of 384 bytes.
 */
int oxi_dh3072_compute_shared_secret(const uint8_t *x_ptr,
                                     const uint8_t *peer_public_key_ptr,
                                     uint8_t *shared_secret_out);

/*
 Generate a DH-3072 key pair `(private_key, public_key)` from the
 caller-supplied DRBG handle (RFC 3526 Group 15, SP 800-56Ar3
 §5.6.1.1).

 The private key `x` is sampled from `[1, q − 1]` via HMAC-DRBG-
 SHA-256 rejection sampling. The public key is `y = 2^x mod p`. On
 success, writes the 384-byte big-endian `x` into `private_out` and
 the 384-byte big-endian `y` into `public_out`. The DRBG handle is
 advanced (its `(K, V, reseed_counter)` state mutates) by the
 rejection-sampling loop.

 The caller is responsible for: (a) allocating the handle via
 [`oxi_hmac_drbg_sha256_new`]; (b) having the handle instantiated
 with [`oxi_hmac_drbg_sha256_instantiate_from_module`], which seeds
 it from the module's seed path, before this call; (c) freeing it via
 [`oxi_hmac_drbg_sha256_free`] after use; and (d) making no two calls
 on the same handle at the same time, because every call changes the
 DRBG's state.

 Returns `Ok = 0` on success, otherwise, in this order:
 `NullPointer = 10` if a pointer is NULL; `InvalidInput = 5` for a DRBG
 handle instantiated by another process and `Uninstantiated = 8` for one
 with no current instantiation, both checked before the module state;
 `NotOperational = 1` if the module is not operational;
 `AlgorithmRestricted = 6` if the active profile blocks DH-3072; the
 DRBG's codes when it produces no output (`Busy = 32`,
 `EntropyUnavailable = 33`, `NotOperational = 1`); and `InvalidInput = 5`
 when rejection sampling exhausts its attempts. On a failure nothing is
 written, except that a refused second copy zeroes the private key
 already copied.

 # Safety

 `drbg` must be NULL or a live handle from [`oxi_hmac_drbg_sha256_new`],
 not in use by another call. Each of `private_out` and `public_out` must
 be NULL or valid for writes of 384 bytes.
 */
int oxi_dh3072_generate_keypair(OxiHmacDrbgSha256 *drbg, uint8_t *private_out, uint8_t *public_out);

/*
 Verify an RSASSA-PKCS#1-v1.5 signature with a 2048-bit RSA public
 key, SHA-256 hash (FIPS 186-5 §5.4 / RFC 8017 §8.2).

 Reads exactly 256 bytes from `n_ptr` (modulus, big-endian), takes
 the public exponent `e` as a `uint64_t`, reads `msg_len` bytes
 from `msg_ptr`, and reads exactly 256 bytes from `sig_ptr`.

 Returns the first of, in this order:
 - `NullPointer = 10`: `n_ptr` or `sig_ptr` is NULL.
 - `InvalidInput = 5`: `msg_ptr` is NULL with a non-zero `msg_len`,
   `msg_len` exceeds `SIZE_MAX / 2`, or a range runs past the end of the
   address space.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit RSA-2048
   PKCS#1 v1.5 verification with SHA-256.
 - `NotOperational = 1`: the module leaves the operational state during
   the verification, whichever answer it was.
 - `InvalidInput = 5`: the modulus is even or its top bit is clear, `e` is
   even or below 65537, the signature is not below the modulus, or the
   message is longer than 2^61 − 1 bytes.
 - `TagMismatch = 22`: the signature does not verify.
 - `Ok = 0`: the signature is valid.

 # Safety

 `n_ptr` and `sig_ptr` must each be NULL or valid for reads of the length
 above, and `msg_ptr` NULL or valid for reads of `msg_len` bytes. No other
 thread may write any of the three during the call.
 */
int oxi_rsa_pkcs1_v15_verify_2048_sha256(const uint8_t *n_ptr,
                                         uint64_t e,
                                         const uint8_t *msg_ptr,
                                         uintptr_t msg_len,
                                         const uint8_t *sig_ptr);

/*
 Verify an RSASSA-PSS signature with a 2048-bit RSA public key,
 SHA-256 as both message hash and MGF1 hash, salt length 32 bytes
 (FIPS 186-5 §5.4 / RFC 8017 §8.1).

 Reads exactly 256 bytes from `n_ptr` (modulus, big-endian), takes the
 public exponent `e` as a `uint64_t`, reads `msg_len` bytes from
 `msg_ptr`, and reads exactly 256 bytes from `sig_ptr`.

 Returns the first of, in this order:
 - `NullPointer = 10`: `n_ptr` or `sig_ptr` is NULL.
 - `InvalidInput = 5`: `msg_ptr` is NULL with a non-zero `msg_len`,
   `msg_len` exceeds `SIZE_MAX / 2`, or a range runs past the end of the
   address space.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit RSA-2048
   PSS verification with SHA-256.
 - `NotOperational = 1`: the module leaves the operational state during
   the verification, whichever answer it was.
 - `InvalidInput = 5`: the modulus is even or its top bit is clear, `e` is
   even or below 65537, the signature is not below the modulus, or the
   message is longer than 2^61 − 1 bytes.
 - `TagMismatch = 22`: the signature does not verify.
 - `Ok = 0`: the signature is valid.

 # Safety

 `n_ptr` and `sig_ptr` must each be NULL or valid for reads of the length
 above, and `msg_ptr` NULL or valid for reads of `msg_len` bytes. No other
 thread may write any of the three during the call.
 */
int oxi_rsa_pss_verify_2048_sha256(const uint8_t *n_ptr,
                                   uint64_t e,
                                   const uint8_t *msg_ptr,
                                   uintptr_t msg_len,
                                   const uint8_t *sig_ptr);

/*
 Verify an RSASSA-PKCS#1-v1.5 signature with a 3072-bit RSA public
 key, SHA-256 hash (FIPS 186-5 §5.4 / RFC 8017 §8.2).

 Reads exactly 384 bytes from `n_ptr` (modulus, big-endian), takes the
 public exponent `e` as a `uint64_t`, reads `msg_len` bytes from
 `msg_ptr`, and reads exactly 384 bytes from `sig_ptr`.

 Returns the first of, in this order:
 - `NullPointer = 10`: `n_ptr` or `sig_ptr` is NULL.
 - `InvalidInput = 5`: `msg_ptr` is NULL with a non-zero `msg_len`,
   `msg_len` exceeds `SIZE_MAX / 2`, or a range runs past the end of the
   address space.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit RSA-3072
   PKCS#1 v1.5 verification with SHA-256.
 - `NotOperational = 1`: the module leaves the operational state during
   the verification, whichever answer it was.
 - `InvalidInput = 5`: the modulus is even or its top bit is clear, `e` is
   even or below 65537, the signature is not below the modulus, or the
   message is longer than 2^61 − 1 bytes.
 - `TagMismatch = 22`: the signature does not verify.
 - `Ok = 0`: the signature is valid.

 # Safety

 `n_ptr` and `sig_ptr` must each be NULL or valid for reads of the length
 above, and `msg_ptr` NULL or valid for reads of `msg_len` bytes. No other
 thread may write any of the three during the call.
 */
int oxi_rsa_pkcs1_v15_verify_3072_sha256(const uint8_t *n_ptr,
                                         uint64_t e,
                                         const uint8_t *msg_ptr,
                                         uintptr_t msg_len,
                                         const uint8_t *sig_ptr);

/*
 Verify an RSASSA-PSS signature with a 3072-bit RSA public key,
 SHA-256 as both message hash and MGF1 hash, salt length 32 bytes
 (FIPS 186-5 §5.4 / RFC 8017 §8.1).

 Reads exactly 384 bytes from `n_ptr` (modulus, big-endian), takes the
 public exponent `e` as a `uint64_t`, reads `msg_len` bytes from
 `msg_ptr`, and reads exactly 384 bytes from `sig_ptr`. PSS parameters:
 `emBits = 3071`, `emLen = 384`, `sLen = hLen = 32`.

 Returns the first of, in this order:
 - `NullPointer = 10`: `n_ptr` or `sig_ptr` is NULL.
 - `InvalidInput = 5`: `msg_ptr` is NULL with a non-zero `msg_len`,
   `msg_len` exceeds `SIZE_MAX / 2`, or a range runs past the end of the
   address space.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit RSA-3072
   PSS verification with SHA-256.
 - `NotOperational = 1`: the module leaves the operational state during
   the verification, whichever answer it was.
 - `InvalidInput = 5`: the modulus is even or its top bit is clear, `e` is
   even or below 65537, the signature is not below the modulus, or the
   message is longer than 2^61 − 1 bytes.
 - `TagMismatch = 22`: the signature does not verify.
 - `Ok = 0`: the signature is valid.

 # Safety

 `n_ptr` and `sig_ptr` must each be NULL or valid for reads of the length
 above, and `msg_ptr` NULL or valid for reads of `msg_len` bytes. No other
 thread may write any of the three during the call.
 */
int oxi_rsa_pss_verify_3072_sha256(const uint8_t *n_ptr,
                                   uint64_t e,
                                   const uint8_t *msg_ptr,
                                   uintptr_t msg_len,
                                   const uint8_t *sig_ptr);

/*
 Verify an RSASSA-PKCS#1-v1.5 signature with a 4096-bit RSA public
 key, SHA-256 hash (FIPS 186-5 §5.4 / RFC 8017 §8.2).

 Reads exactly 512 bytes from `n_ptr` (modulus, big-endian), takes the
 public exponent `e` as a `uint64_t`, reads `msg_len` bytes from
 `msg_ptr`, and reads exactly 512 bytes from `sig_ptr`.

 Returns the first of, in this order:
 - `NullPointer = 10`: `n_ptr` or `sig_ptr` is NULL.
 - `InvalidInput = 5`: `msg_ptr` is NULL with a non-zero `msg_len`,
   `msg_len` exceeds `SIZE_MAX / 2`, or a range runs past the end of the
   address space.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit RSA-4096
   PKCS#1 v1.5 verification with SHA-256.
 - `NotOperational = 1`: the module leaves the operational state during
   the verification, whichever answer it was.
 - `InvalidInput = 5`: the modulus is even or its top bit is clear, `e` is
   even or below 65537, the signature is not below the modulus, or the
   message is longer than 2^61 − 1 bytes.
 - `TagMismatch = 22`: the signature does not verify.
 - `Ok = 0`: the signature is valid.

 # Safety

 `n_ptr` and `sig_ptr` must each be NULL or valid for reads of the length
 above, and `msg_ptr` NULL or valid for reads of `msg_len` bytes. No other
 thread may write any of the three during the call.
 */
int oxi_rsa_pkcs1_v15_verify_4096_sha256(const uint8_t *n_ptr,
                                         uint64_t e,
                                         const uint8_t *msg_ptr,
                                         uintptr_t msg_len,
                                         const uint8_t *sig_ptr);

/*
 Verify an RSASSA-PSS signature with a 4096-bit RSA public key,
 SHA-256 as both message hash and MGF1 hash, salt length 32 bytes
 (FIPS 186-5 §5.4 / RFC 8017 §8.1).

 Reads exactly 512 bytes from `n_ptr` (modulus, big-endian), takes the
 public exponent `e` as a `uint64_t`, reads `msg_len` bytes from
 `msg_ptr`, and reads exactly 512 bytes from `sig_ptr`. PSS parameters:
 `emBits = 4095`, `emLen = 512`, `sLen = hLen = 32`.

 Returns the first of, in this order:
 - `NullPointer = 10`: `n_ptr` or `sig_ptr` is NULL.
 - `InvalidInput = 5`: `msg_ptr` is NULL with a non-zero `msg_len`,
   `msg_len` exceeds `SIZE_MAX / 2`, or a range runs past the end of the
   address space.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit RSA-4096
   PSS verification with SHA-256.
 - `NotOperational = 1`: the module leaves the operational state during
   the verification, whichever answer it was.
 - `InvalidInput = 5`: the modulus is even or its top bit is clear, `e` is
   even or below 65537, the signature is not below the modulus, or the
   message is longer than 2^61 − 1 bytes.
 - `TagMismatch = 22`: the signature does not verify.
 - `Ok = 0`: the signature is valid.

 # Safety

 `n_ptr` and `sig_ptr` must each be NULL or valid for reads of the length
 above, and `msg_ptr` NULL or valid for reads of `msg_len` bytes. No other
 thread may write any of the three during the call.
 */
int oxi_rsa_pss_verify_4096_sha256(const uint8_t *n_ptr,
                                   uint64_t e,
                                   const uint8_t *msg_ptr,
                                   uintptr_t msg_len,
                                   const uint8_t *sig_ptr);

/*
 ML-DSA-87 key generation (FIPS 204 Algorithm 1): draws the seed ξ from
 the caller's DRBG handle, expands the key pair and runs the pairwise
 consistency test on it (FIPS 140-3 IG 10.3.A) before anything is
 written.

 Buffers: `pk_out`, 2592 writable bytes; `sk_out`, 4896 writable bytes;
 `seed_out`, 32 writable bytes or NULL. With `seed_out` NULL the module
 zeroizes ξ and returns only the pair. Otherwise ξ is written to
 `seed_out`, and [`oxi_ml_dsa_87_expand_key`] reproduces the pair from
 it; ξ computes the secret key and needs the same protection (FIPS 204
 §3.6.3).

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when `rbg`,
   `pk_out` or `sk_out` is NULL, `InvalidInput = 5` when a range runs
   past the top of the address space.
 - `InvalidInput = 5`: an output shares a byte with another output or
   with the handle.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit ML-DSA-87
   key generation, or the handle's DRBG.
 - `InvalidInput = 5`: the handle was instantiated by another process, or
   was in use by a thread of another process at a `fork`.
 - `Busy = 32`: the handle is in use by another call.
 - `RbgTooWeak = 31`: the DRBG's security strength is below 256 bits;
   nothing is drawn.
 - The DRBG's codes: `Uninstantiated = 8` for a handle with
   no current instantiation; `Busy = 32` when its reseed waits too long
   on a seed path another thread holds; `EntropyUnavailable = 33` when
   the entropy source fails during that reseed.
 - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
   The module has entered its error state.
 - `NotOperational = 1`: the module leaves the operational state before
   the outputs are copied.

 On a failure nothing is written, except that a refused later copy
 zeroes the outputs already copied.

 # Safety

 `rbg` must be NULL or a live handle from a `_new_rbg` function, and
 every non-NULL buffer valid for writes of its stated length.
 */
int oxi_ml_dsa_87_keygen_rbg(OxiDrbg *rbg, uint8_t *pk_out, uint8_t *sk_out, uint8_t *seed_out);

/*
 ML-DSA-87 key expansion from a stored seed ξ (FIPS 204 Algorithm 6),
 with the pairwise consistency test run on the pair before anything is
 written (FIPS 140-3 IG 10.3.A). A seed that did not come from
 [`oxi_ml_dsa_87_keygen_rbg`] is a private key imported into the module.

 Buffers: `seed_ptr`, 32 bytes; `pk_out`, 2592 writable bytes; `sk_out`,
 4896 writable bytes.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when it is NULL,
   `InvalidInput = 5` when its range runs past the top of the address
   space.
 - `InvalidInput = 5`: an output shares a byte with the seed or with the
   other output.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit ML-DSA-87
   key expansion.
 - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
   The module has entered its error state.
 - `NotOperational = 1`: the module leaves the operational state before
   the outputs are copied.

 On a failure nothing is written, except that a refused second copy
 zeroes the public key already copied.

 # Safety

 Every non-NULL buffer must be valid for its stated length.
 */
int oxi_ml_dsa_87_expand_key(const uint8_t *seed_ptr, uint8_t *pk_out, uint8_t *sk_out);

/*
 Sign a message with ML-DSA-87 (FIPS 204 §5.2 Algorithm 2).

 Reads exactly 4896 bytes from `sk_ptr`, `msg_len` bytes from
 `msg_ptr`, and `ctx_len` bytes from `ctx_ptr`. Writes the
 4627-byte signature into `sig_out`. Pass `ctx_len = 0` (with any
 `ctx_ptr`) for the empty context.

 Signing is the deterministic variant (FIPS 204 §3.4): the same
 `(sk, msg, ctx)` gives the same signature on every call.

 Returns `Ok = 0` on success, `NullPointer = 10` for a NULL `sk_ptr` or
 `sig_out` or a NULL pointer with a non-zero length, `NotOperational = 1`
 when the module is not operational, `AlgorithmRestricted = 6` when the
 active profile does not admit the parameter set's signing, and
 `InvalidInput = 5` when `msg_len` exceeds `PTRDIFF_MAX`, `ctx_len`
 exceeds 255 (FIPS 204 §5.2) or the signing loop reaches its iteration
 bound.

 # Safety

 Each non-NULL pointer must be valid: `sk_ptr` for reads of 4896 bytes,
 `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes, and `sig_out`
 for writes of 4627 bytes.
 */
int oxi_ml_dsa_87_sign(const uint8_t *sk_ptr,
                       const uint8_t *msg_ptr,
                       uintptr_t msg_len,
                       const uint8_t *ctx_ptr,
                       uintptr_t ctx_len,
                       uint8_t *sig_out);

/*
 Verify an ML-DSA-87 signature (FIPS 204 §5.3 Algorithm 3).

 Reads exactly 2592 bytes from `pk_ptr`, `msg_len` bytes from
 `msg_ptr`, `ctx_len` bytes from `ctx_ptr`, and 4627 bytes from
 `sig_ptr`. Pass `ctx_len = 0` for the empty context.

 Returns `OxiResult::Ok = 0` for a valid signature,
 `OxiResult::TagMismatch = 22` for any verification failure
 (a malformed signature included) or if `ctx_len` exceeds 255 (FIPS 204
 §5.3), `NullPointer = 10` if `pk_ptr` or
 `sig_ptr` is NULL or `msg_ptr` or `ctx_ptr` is NULL with a non-zero
 length, `InvalidInput = 5` if `msg_len` or `ctx_len` exceeds
 `PTRDIFF_MAX`, `NotOperational = 1` when the module is not operational, or
 `AlgorithmRestricted = 6` when the active profile does not admit the
 parameter set's verification.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 2592 bytes,
 `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes and `sig_ptr`
 of 4627 bytes.
 */
int oxi_ml_dsa_87_verify(const uint8_t *pk_ptr,
                         const uint8_t *msg_ptr,
                         uintptr_t msg_len,
                         const uint8_t *ctx_ptr,
                         uintptr_t ctx_len,
                         const uint8_t *sig_ptr);

/*
 ML-DSA-44 key generation (FIPS 204 Algorithm 1): draws the seed ξ from
 the caller's DRBG handle, expands the key pair and runs the pairwise
 consistency test on it (FIPS 140-3 IG 10.3.A) before anything is
 written.

 Buffers: `pk_out`, 1312 writable bytes; `sk_out`, 2560 writable bytes;
 `seed_out`, 32 writable bytes or NULL. With `seed_out` NULL the module
 zeroizes ξ and returns only the pair. Otherwise ξ is written to
 `seed_out`, and [`oxi_ml_dsa_44_expand_key`] reproduces the pair from
 it; ξ computes the secret key and needs the same protection (FIPS 204
 §3.6.3).

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when `rbg`,
   `pk_out` or `sk_out` is NULL, `InvalidInput = 5` when a range runs
   past the top of the address space.
 - `InvalidInput = 5`: an output shares a byte with another output or
   with the handle.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit ML-DSA-44
   key generation, or the handle's DRBG.
 - `InvalidInput = 5`: the handle was instantiated by another process, or
   was in use by a thread of another process at a `fork`.
 - `Busy = 32`: the handle is in use by another call.
 - `RbgTooWeak = 31`: the DRBG's security strength is below 192 bits;
   nothing is drawn.
 - The DRBG's codes: `Uninstantiated = 8` for a handle with
   no current instantiation; `Busy = 32` when its reseed waits too long
   on a seed path another thread holds; `EntropyUnavailable = 33` when
   the entropy source fails during that reseed.
 - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
   The module has entered its error state.
 - `NotOperational = 1`: the module leaves the operational state before
   the outputs are copied.

 On a failure nothing is written, except that a refused later copy
 zeroes the outputs already copied.

 # Safety

 `rbg` must be NULL or a live handle from a `_new_rbg` function, and
 every non-NULL buffer valid for writes of its stated length.
 */
int oxi_ml_dsa_44_keygen_rbg(OxiDrbg *rbg, uint8_t *pk_out, uint8_t *sk_out, uint8_t *seed_out);

/*
 ML-DSA-44 key expansion from a stored seed ξ (FIPS 204 Algorithm 6),
 with the pairwise consistency test run on the pair before anything is
 written (FIPS 140-3 IG 10.3.A). A seed that did not come from
 [`oxi_ml_dsa_44_keygen_rbg`] is a private key imported into the module.

 Buffers: `seed_ptr`, 32 bytes; `pk_out`, 1312 writable bytes; `sk_out`,
 2560 writable bytes.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when it is NULL,
   `InvalidInput = 5` when its range runs past the top of the address
   space.
 - `InvalidInput = 5`: an output shares a byte with the seed or with the
   other output.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit ML-DSA-44
   key expansion.
 - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
   The module has entered its error state.
 - `NotOperational = 1`: the module leaves the operational state before
   the outputs are copied.

 On a failure nothing is written, except that a refused second copy
 zeroes the public key already copied.

 # Safety

 Every non-NULL buffer must be valid for its stated length.
 */
int oxi_ml_dsa_44_expand_key(const uint8_t *seed_ptr, uint8_t *pk_out, uint8_t *sk_out);

/*
 Sign a message with ML-DSA-44 (FIPS 204 §5.2 Algorithm 2).

 Reads exactly 2560 bytes from `sk_ptr`, `msg_len` bytes from
 `msg_ptr`, and `ctx_len` bytes from `ctx_ptr`. Writes the
 2420-byte signature into `sig_out`. Pass `ctx_len = 0` (with any
 `ctx_ptr`) for the empty context.

 Signing is the deterministic variant (FIPS 204 §3.4): the same
 `(sk, msg, ctx)` gives the same signature on every call.

 Returns `Ok = 0` on success, `NullPointer = 10` for a NULL `sk_ptr` or
 `sig_out` or a NULL pointer with a non-zero length, `NotOperational = 1`
 when the module is not operational, `AlgorithmRestricted = 6` when the
 active profile does not admit the parameter set's signing, and
 `InvalidInput = 5` when `msg_len` exceeds `PTRDIFF_MAX`, `ctx_len`
 exceeds 255 (FIPS 204 §5.2) or the signing loop reaches its iteration
 bound.

 # Safety

 Each non-NULL pointer must be valid: `sk_ptr` for reads of 2560 bytes,
 `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes, and `sig_out`
 for writes of 2420 bytes.
 */
int oxi_ml_dsa_44_sign(const uint8_t *sk_ptr,
                       const uint8_t *msg_ptr,
                       uintptr_t msg_len,
                       const uint8_t *ctx_ptr,
                       uintptr_t ctx_len,
                       uint8_t *sig_out);

/*
 Verify an ML-DSA-44 signature (FIPS 204 §5.3 Algorithm 3).

 Reads exactly 1312 bytes from `pk_ptr`, `msg_len` bytes from
 `msg_ptr`, `ctx_len` bytes from `ctx_ptr`, and 2420 bytes from
 `sig_ptr`. Pass `ctx_len = 0` for the empty context.

 Returns `OxiResult::Ok = 0` for a valid signature,
 `OxiResult::TagMismatch = 22` for any verification failure
 (a malformed signature included) or if `ctx_len` exceeds 255 (FIPS 204
 §5.3), `NullPointer = 10` if `pk_ptr` or
 `sig_ptr` is NULL or `msg_ptr` or `ctx_ptr` is NULL with a non-zero
 length, `InvalidInput = 5` if `msg_len` or `ctx_len` exceeds
 `PTRDIFF_MAX`, `NotOperational = 1` when the module is not operational, or
 `AlgorithmRestricted = 6` when the active profile does not admit the
 parameter set's verification.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 1312 bytes,
 `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes and `sig_ptr`
 of 2420 bytes.
 */
int oxi_ml_dsa_44_verify(const uint8_t *pk_ptr,
                         const uint8_t *msg_ptr,
                         uintptr_t msg_len,
                         const uint8_t *ctx_ptr,
                         uintptr_t ctx_len,
                         const uint8_t *sig_ptr);

/*
 ML-DSA-65 key generation (FIPS 204 Algorithm 1): draws the seed ξ from
 the caller's DRBG handle, expands the key pair and runs the pairwise
 consistency test on it (FIPS 140-3 IG 10.3.A) before anything is
 written.

 Buffers: `pk_out`, 1952 writable bytes; `sk_out`, 4032 writable bytes;
 `seed_out`, 32 writable bytes or NULL. With `seed_out` NULL the module
 zeroizes ξ and returns only the pair. Otherwise ξ is written to
 `seed_out`, and [`oxi_ml_dsa_65_expand_key`] reproduces the pair from
 it; ξ computes the secret key and needs the same protection (FIPS 204
 §3.6.3).

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when `rbg`,
   `pk_out` or `sk_out` is NULL, `InvalidInput = 5` when a range runs
   past the top of the address space.
 - `InvalidInput = 5`: an output shares a byte with another output or
   with the handle.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit ML-DSA-65
   key generation, or the handle's DRBG.
 - `InvalidInput = 5`: the handle was instantiated by another process, or
   was in use by a thread of another process at a `fork`.
 - `Busy = 32`: the handle is in use by another call.
 - `RbgTooWeak = 31`: the DRBG's security strength is below 192 bits;
   nothing is drawn.
 - The DRBG's codes: `Uninstantiated = 8` for a handle with
   no current instantiation; `Busy = 32` when its reseed waits too long
   on a seed path another thread holds; `EntropyUnavailable = 33` when
   the entropy source fails during that reseed.
 - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
   The module has entered its error state.
 - `NotOperational = 1`: the module leaves the operational state before
   the outputs are copied.

 On a failure nothing is written, except that a refused later copy
 zeroes the outputs already copied.

 # Safety

 `rbg` must be NULL or a live handle from a `_new_rbg` function, and
 every non-NULL buffer valid for writes of its stated length.
 */
int oxi_ml_dsa_65_keygen_rbg(OxiDrbg *rbg, uint8_t *pk_out, uint8_t *sk_out, uint8_t *seed_out);

/*
 ML-DSA-65 key expansion from a stored seed ξ (FIPS 204 Algorithm 6),
 with the pairwise consistency test run on the pair before anything is
 written (FIPS 140-3 IG 10.3.A). A seed that did not come from
 [`oxi_ml_dsa_65_keygen_rbg`] is a private key imported into the module.

 Buffers: `seed_ptr`, 32 bytes; `pk_out`, 1952 writable bytes; `sk_out`,
 4032 writable bytes.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when it is NULL,
   `InvalidInput = 5` when its range runs past the top of the address
   space.
 - `InvalidInput = 5`: an output shares a byte with the seed or with the
   other output.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit ML-DSA-65
   key expansion.
 - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
   The module has entered its error state.
 - `NotOperational = 1`: the module leaves the operational state before
   the outputs are copied.

 On a failure nothing is written, except that a refused second copy
 zeroes the public key already copied.

 # Safety

 Every non-NULL buffer must be valid for its stated length.
 */
int oxi_ml_dsa_65_expand_key(const uint8_t *seed_ptr, uint8_t *pk_out, uint8_t *sk_out);

/*
 Sign a message with ML-DSA-65 (FIPS 204 §5.2 Algorithm 2).

 Reads exactly 4032 bytes from `sk_ptr`, `msg_len` bytes from
 `msg_ptr`, and `ctx_len` bytes from `ctx_ptr`. Writes the
 3309-byte signature into `sig_out`. Pass `ctx_len = 0` (with any
 `ctx_ptr`) for the empty context.

 Signing is the deterministic variant (FIPS 204 §3.4): the same
 `(sk, msg, ctx)` gives the same signature on every call.

 Returns `Ok = 0` on success, `NullPointer = 10` for a NULL `sk_ptr` or
 `sig_out` or a NULL pointer with a non-zero length, `NotOperational = 1`
 when the module is not operational, `AlgorithmRestricted = 6` when the
 active profile does not admit the parameter set's signing, and
 `InvalidInput = 5` when `msg_len` exceeds `PTRDIFF_MAX`, `ctx_len`
 exceeds 255 (FIPS 204 §5.2) or the signing loop reaches its iteration
 bound.

 # Safety

 Each non-NULL pointer must be valid: `sk_ptr` for reads of 4032 bytes,
 `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes, and `sig_out`
 for writes of 3309 bytes.
 */
int oxi_ml_dsa_65_sign(const uint8_t *sk_ptr,
                       const uint8_t *msg_ptr,
                       uintptr_t msg_len,
                       const uint8_t *ctx_ptr,
                       uintptr_t ctx_len,
                       uint8_t *sig_out);

/*
 Verify an ML-DSA-65 signature (FIPS 204 §5.3 Algorithm 3).

 Reads exactly 1952 bytes from `pk_ptr`, `msg_len` bytes from
 `msg_ptr`, `ctx_len` bytes from `ctx_ptr`, and 3309 bytes from
 `sig_ptr`. Pass `ctx_len = 0` for the empty context.

 Returns `OxiResult::Ok = 0` for a valid signature,
 `OxiResult::TagMismatch = 22` for any verification failure
 (a malformed signature included) or if `ctx_len` exceeds 255 (FIPS 204
 §5.3), `NullPointer = 10` if `pk_ptr` or
 `sig_ptr` is NULL or `msg_ptr` or `ctx_ptr` is NULL with a non-zero
 length, `InvalidInput = 5` if `msg_len` or `ctx_len` exceeds
 `PTRDIFF_MAX`, `NotOperational = 1` when the module is not operational, or
 `AlgorithmRestricted = 6` when the active profile does not admit the
 parameter set's verification.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 1952 bytes,
 `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes and `sig_ptr`
 of 3309 bytes.
 */
int oxi_ml_dsa_65_verify(const uint8_t *pk_ptr,
                         const uint8_t *msg_ptr,
                         uintptr_t msg_len,
                         const uint8_t *ctx_ptr,
                         uintptr_t ctx_len,
                         const uint8_t *sig_ptr);

/*
 ML-KEM-1024 key generation (FIPS 203 Algorithm 19): draws the seeds d
 and z from the caller's DRBG handle, expands the key pair and runs the
 pairwise consistency test on it (FIPS 140-3 IG 10.3.A) before anything
 is written.

 Buffers: `ek_out`, 1568 writable bytes; `dk_out`, 3168 writable bytes;
 `seed_out`, 64 writable bytes or NULL. With `seed_out` NULL the module
 zeroizes d and z and returns only the pair. Otherwise `d ‖ z` is written
 to `seed_out`, d first, and [`oxi_ml_kem_1024_expand_key`] reproduces
 the pair from it; the seed computes the decapsulation key and needs the
 same protection.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when `rbg`,
   `ek_out` or `dk_out` is NULL, `InvalidInput = 5` when a range runs
   past the top of the address space.
 - `InvalidInput = 5`: an output shares a byte with another output or
   with the handle.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   ML-KEM-1024 key generation, or the handle's DRBG.
 - `InvalidInput = 5`: the handle was instantiated by another process, or
   was in use by a thread of another process at a `fork`.
 - `Busy = 32`: the handle is in use by another call.
 - `RbgTooWeak = 31`: the DRBG's security strength is below 256 bits;
   nothing is drawn.
 - The DRBG's codes: `Uninstantiated = 8` for a handle with
   no current instantiation; `Busy = 32` when its reseed waits too long
   on a seed path another thread holds; `EntropyUnavailable = 33` when
   the entropy source fails during that reseed.
 - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
   The module has entered its error state.
 - `NotOperational = 1`: the module leaves the operational state before
   the outputs are copied.

 On a failure nothing is written, except that a refused later copy
 zeroes the outputs already copied.

 # Safety

 `rbg` must be NULL or a live handle from a `_new_rbg` function, and
 every non-NULL buffer valid for writes of its stated length.
 */
int oxi_ml_kem_1024_keygen_rbg(OxiDrbg *rbg, uint8_t *ek_out, uint8_t *dk_out, uint8_t *seed_out);

/*
 ML-KEM-1024 key expansion from a stored seed (FIPS 203 Algorithm 16),
 with the pairwise consistency test run on the pair before anything is
 written (FIPS 140-3 IG 10.3.A). `d` is the K-PKE seed and `z` the
 implicit-rejection seed; the two are not interchangeable. A seed that
 did not come from [`oxi_ml_kem_1024_keygen_rbg`] is a private key
 imported into the module.

 Buffers: `d_ptr` and `z_ptr`, 32 bytes each; `ek_out`, 1568 writable
 bytes; `dk_out`, 3168 writable bytes.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when it is NULL,
   `InvalidInput = 5` when its range runs past the top of the address
   space.
 - `InvalidInput = 5`: an output shares a byte with a seed or with the
   other output.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   ML-KEM-1024 key expansion.
 - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
   The module has entered its error state.
 - `NotOperational = 1`: the module leaves the operational state before
   the outputs are copied.

 On a failure nothing is written, except that a refused second copy
 zeroes the encapsulation key already copied.

 # Safety

 Every non-NULL buffer must be valid for its stated length.
 */
int oxi_ml_kem_1024_expand_key(const uint8_t *d_ptr,
                               const uint8_t *z_ptr,
                               uint8_t *ek_out,
                               uint8_t *dk_out);

/*
 ML-KEM-1024 encapsulation (FIPS 203 Algorithm 20): checks `ek` (FIPS 203
 §7.2), draws m from the caller's DRBG handle and encapsulates against
 `ek`.

 Buffers: `ek_ptr`, 1568 bytes; `ss_out`, 32 writable bytes; `ct_out`,
 1568 writable bytes.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when it is NULL,
   `InvalidInput = 5` when its range runs past the top of the address
   space.
 - `InvalidInput = 5`: an output shares a byte with `ek`, with the other
   output or with the handle, or `ek` shares a byte with the handle.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   ML-KEM-1024 encapsulation, or the handle's DRBG.
 - `InvalidInput = 5`: the handle was instantiated by another process, or
   was in use by a thread of another process at a `fork`.
 - `Busy = 32`: the handle is in use by another call.
 - `InvalidInput = 5`: `ek` fails the §7.2 modulus check; nothing is
   drawn.
 - `RbgTooWeak = 31`: the DRBG's security strength is below 256 bits;
   nothing is drawn.
 - The DRBG's codes: `Uninstantiated = 8` for a handle with
   no current instantiation; `Busy = 32` when its reseed waits too long
   on a seed path another thread holds; `EntropyUnavailable = 33` when
   the entropy source fails during that reseed.
 - `NotOperational = 1`: the module leaves the operational state before
   the outputs are copied.

 On a failure nothing is written, except that a refused second copy
 zeroes the shared secret already copied.

 # Safety

 `rbg` must be NULL or a live handle from a `_new_rbg` function, and
 every non-NULL buffer valid for its stated length.
 */
int oxi_ml_kem_1024_encapsulate_rbg(const uint8_t *ek_ptr,
                                    OxiDrbg *rbg,
                                    uint8_t *ss_out,
                                    uint8_t *ct_out);

/*
 ML-KEM-1024 decapsulation (FIPS 203 Algorithm 21): checks `dk` (FIPS 203
 §7.3) and decapsulates `ct` under it.

 Buffers: `dk_ptr`, 3168 bytes; `ct_ptr`, 1568 bytes; `ss_out`, 32
 writable bytes. A ciphertext that does not match `dk` is not an error:
 implicit rejection (FIPS 203 §6.3) returns `Ok = 0` with a pseudorandom
 shared secret derived from `z` and `ct`.

 Returns `Ok = 0` on success, `NullPointer = 10` for a NULL pointer,
 `InvalidInput = 5` when `ss_out` shares a byte with `dk` or `ct` or a
 range runs past the top of the address space,
 `NotOperational = 1` when the module is not operational,
 `AlgorithmRestricted = 6` when the active profile does not admit
 ML-KEM-1024 decapsulation, and `InvalidInput = 5` when `dk` fails the
 §7.3 hash check. The shared secret is written only on success.

 # Safety

 Every non-NULL buffer must be valid for its stated length.
 */
int oxi_ml_kem_1024_decapsulate(const uint8_t *dk_ptr, const uint8_t *ct_ptr, uint8_t *ss_out);

/*
 ML-KEM-512 key generation (FIPS 203 Algorithm 19): draws the seeds d
 and z from the caller's DRBG handle, expands the key pair and runs the
 pairwise consistency test on it (FIPS 140-3 IG 10.3.A) before anything
 is written.

 Buffers: `ek_out`, 800 writable bytes; `dk_out`, 1632 writable bytes;
 `seed_out`, 64 writable bytes or NULL. With `seed_out` NULL the module
 zeroizes d and z and returns only the pair. Otherwise `d ‖ z` is written
 to `seed_out`, d first, and [`oxi_ml_kem_512_expand_key`] reproduces
 the pair from it; the seed computes the decapsulation key and needs the
 same protection.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when `rbg`,
   `ek_out` or `dk_out` is NULL, `InvalidInput = 5` when a range runs
   past the top of the address space.
 - `InvalidInput = 5`: an output shares a byte with another output or
   with the handle.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   ML-KEM-512 key generation, or the handle's DRBG.
 - `InvalidInput = 5`: the handle was instantiated by another process, or
   was in use by a thread of another process at a `fork`.
 - `Busy = 32`: the handle is in use by another call.
 - `RbgTooWeak = 31` is not returned: it would need a DRBG below 128
   bits of security strength, and no `OxiDrbg` is.
 - The DRBG's codes: `Uninstantiated = 8` for a handle with
   no current instantiation; `Busy = 32` when its reseed waits too long
   on a seed path another thread holds; `EntropyUnavailable = 33` when
   the entropy source fails during that reseed.
 - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
   The module has entered its error state.
 - `NotOperational = 1`: the module leaves the operational state before
   the outputs are copied.

 On a failure nothing is written, except that a refused later copy
 zeroes the outputs already copied.

 # Safety

 `rbg` must be NULL or a live handle from a `_new_rbg` function, and
 every non-NULL buffer valid for writes of its stated length.
 */
int oxi_ml_kem_512_keygen_rbg(OxiDrbg *rbg, uint8_t *ek_out, uint8_t *dk_out, uint8_t *seed_out);

/*
 ML-KEM-512 key expansion from a stored seed (FIPS 203 Algorithm 16),
 with the pairwise consistency test run on the pair before anything is
 written (FIPS 140-3 IG 10.3.A). `d` is the K-PKE seed and `z` the
 implicit-rejection seed; the two are not interchangeable. A seed that
 did not come from [`oxi_ml_kem_512_keygen_rbg`] is a private key
 imported into the module.

 Buffers: `d_ptr` and `z_ptr`, 32 bytes each; `ek_out`, 800 writable
 bytes; `dk_out`, 1632 writable bytes.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when it is NULL,
   `InvalidInput = 5` when its range runs past the top of the address
   space.
 - `InvalidInput = 5`: an output shares a byte with a seed or with the
   other output.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   ML-KEM-512 key expansion.
 - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
   The module has entered its error state.
 - `NotOperational = 1`: the module leaves the operational state before
   the outputs are copied.

 On a failure nothing is written, except that a refused second copy
 zeroes the encapsulation key already copied.

 # Safety

 Every non-NULL buffer must be valid for its stated length.
 */
int oxi_ml_kem_512_expand_key(const uint8_t *d_ptr,
                              const uint8_t *z_ptr,
                              uint8_t *ek_out,
                              uint8_t *dk_out);

/*
 ML-KEM-512 encapsulation (FIPS 203 Algorithm 20): checks `ek` (FIPS 203
 §7.2), draws m from the caller's DRBG handle and encapsulates against
 `ek`.

 Buffers: `ek_ptr`, 800 bytes; `ss_out`, 32 writable bytes; `ct_out`,
 768 writable bytes.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when it is NULL,
   `InvalidInput = 5` when its range runs past the top of the address
   space.
 - `InvalidInput = 5`: an output shares a byte with `ek`, with the other
   output or with the handle, or `ek` shares a byte with the handle.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   ML-KEM-512 encapsulation, or the handle's DRBG.
 - `InvalidInput = 5`: the handle was instantiated by another process, or
   was in use by a thread of another process at a `fork`.
 - `Busy = 32`: the handle is in use by another call.
 - `InvalidInput = 5`: `ek` fails the §7.2 modulus check; nothing is
   drawn.
 - `RbgTooWeak = 31` is not returned: it would need a DRBG below 128
   bits of security strength, and no `OxiDrbg` is.
 - The DRBG's codes: `Uninstantiated = 8` for a handle with
   no current instantiation; `Busy = 32` when its reseed waits too long
   on a seed path another thread holds; `EntropyUnavailable = 33` when
   the entropy source fails during that reseed.
 - `NotOperational = 1`: the module leaves the operational state before
   the outputs are copied.

 On a failure nothing is written, except that a refused second copy
 zeroes the shared secret already copied.

 # Safety

 `rbg` must be NULL or a live handle from a `_new_rbg` function, and
 every non-NULL buffer valid for its stated length.
 */
int oxi_ml_kem_512_encapsulate_rbg(const uint8_t *ek_ptr,
                                   OxiDrbg *rbg,
                                   uint8_t *ss_out,
                                   uint8_t *ct_out);

/*
 ML-KEM-512 decapsulation (FIPS 203 Algorithm 21): checks `dk` (FIPS 203
 §7.3) and decapsulates `ct` under it.

 Buffers: `dk_ptr`, 1632 bytes; `ct_ptr`, 768 bytes; `ss_out`, 32
 writable bytes. A ciphertext that does not match `dk` is not an error:
 implicit rejection (FIPS 203 §6.3) returns `Ok = 0` with a pseudorandom
 shared secret derived from `z` and `ct`.

 Returns `Ok = 0` on success, `NullPointer = 10` for a NULL pointer,
 `InvalidInput = 5` when `ss_out` shares a byte with `dk` or `ct` or a
 range runs past the top of the address space,
 `NotOperational = 1` when the module is not operational,
 `AlgorithmRestricted = 6` when the active profile does not admit
 ML-KEM-512 decapsulation, and `InvalidInput = 5` when `dk` fails the
 §7.3 hash check. The shared secret is written only on success.

 # Safety

 Every non-NULL buffer must be valid for its stated length.
 */
int oxi_ml_kem_512_decapsulate(const uint8_t *dk_ptr, const uint8_t *ct_ptr, uint8_t *ss_out);

/*
 ML-KEM-768 key generation (FIPS 203 Algorithm 19): draws the seeds d
 and z from the caller's DRBG handle, expands the key pair and runs the
 pairwise consistency test on it (FIPS 140-3 IG 10.3.A) before anything
 is written.

 Buffers: `ek_out`, 1184 writable bytes; `dk_out`, 2400 writable bytes;
 `seed_out`, 64 writable bytes or NULL. With `seed_out` NULL the module
 zeroizes d and z and returns only the pair. Otherwise `d ‖ z` is written
 to `seed_out`, d first, and [`oxi_ml_kem_768_expand_key`] reproduces
 the pair from it; the seed computes the decapsulation key and needs the
 same protection.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when `rbg`,
   `ek_out` or `dk_out` is NULL, `InvalidInput = 5` when a range runs
   past the top of the address space.
 - `InvalidInput = 5`: an output shares a byte with another output or
   with the handle.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   ML-KEM-768 key generation, or the handle's DRBG.
 - `InvalidInput = 5`: the handle was instantiated by another process, or
   was in use by a thread of another process at a `fork`.
 - `Busy = 32`: the handle is in use by another call.
 - `RbgTooWeak = 31`: the DRBG's security strength is below 192 bits;
   nothing is drawn.
 - The DRBG's codes: `Uninstantiated = 8` for a handle with
   no current instantiation; `Busy = 32` when its reseed waits too long
   on a seed path another thread holds; `EntropyUnavailable = 33` when
   the entropy source fails during that reseed.
 - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
   The module has entered its error state.
 - `NotOperational = 1`: the module leaves the operational state before
   the outputs are copied.

 On a failure nothing is written, except that a refused later copy
 zeroes the outputs already copied.

 # Safety

 `rbg` must be NULL or a live handle from a `_new_rbg` function, and
 every non-NULL buffer valid for writes of its stated length.
 */
int oxi_ml_kem_768_keygen_rbg(OxiDrbg *rbg, uint8_t *ek_out, uint8_t *dk_out, uint8_t *seed_out);

/*
 ML-KEM-768 key expansion from a stored seed (FIPS 203 Algorithm 16),
 with the pairwise consistency test run on the pair before anything is
 written (FIPS 140-3 IG 10.3.A). `d` is the K-PKE seed and `z` the
 implicit-rejection seed; the two are not interchangeable. A seed that
 did not come from [`oxi_ml_kem_768_keygen_rbg`] is a private key
 imported into the module.

 Buffers: `d_ptr` and `z_ptr`, 32 bytes each; `ek_out`, 1184 writable
 bytes; `dk_out`, 2400 writable bytes.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when it is NULL,
   `InvalidInput = 5` when its range runs past the top of the address
   space.
 - `InvalidInput = 5`: an output shares a byte with a seed or with the
   other output.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   ML-KEM-768 key expansion.
 - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
   The module has entered its error state.
 - `NotOperational = 1`: the module leaves the operational state before
   the outputs are copied.

 On a failure nothing is written, except that a refused second copy
 zeroes the encapsulation key already copied.

 # Safety

 Every non-NULL buffer must be valid for its stated length.
 */
int oxi_ml_kem_768_expand_key(const uint8_t *d_ptr,
                              const uint8_t *z_ptr,
                              uint8_t *ek_out,
                              uint8_t *dk_out);

/*
 ML-KEM-768 encapsulation (FIPS 203 Algorithm 20): checks `ek` (FIPS 203
 §7.2), draws m from the caller's DRBG handle and encapsulates against
 `ek`.

 Buffers: `ek_ptr`, 1184 bytes; `ss_out`, 32 writable bytes; `ct_out`,
 1088 writable bytes.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when it is NULL,
   `InvalidInput = 5` when its range runs past the top of the address
   space.
 - `InvalidInput = 5`: an output shares a byte with `ek`, with the other
   output or with the handle, or `ek` shares a byte with the handle.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   ML-KEM-768 encapsulation, or the handle's DRBG.
 - `InvalidInput = 5`: the handle was instantiated by another process, or
   was in use by a thread of another process at a `fork`.
 - `Busy = 32`: the handle is in use by another call.
 - `InvalidInput = 5`: `ek` fails the §7.2 modulus check; nothing is
   drawn.
 - `RbgTooWeak = 31`: the DRBG's security strength is below 192 bits;
   nothing is drawn.
 - The DRBG's codes: `Uninstantiated = 8` for a handle with
   no current instantiation; `Busy = 32` when its reseed waits too long
   on a seed path another thread holds; `EntropyUnavailable = 33` when
   the entropy source fails during that reseed.
 - `NotOperational = 1`: the module leaves the operational state before
   the outputs are copied.

 On a failure nothing is written, except that a refused second copy
 zeroes the shared secret already copied.

 # Safety

 `rbg` must be NULL or a live handle from a `_new_rbg` function, and
 every non-NULL buffer valid for its stated length.
 */
int oxi_ml_kem_768_encapsulate_rbg(const uint8_t *ek_ptr,
                                   OxiDrbg *rbg,
                                   uint8_t *ss_out,
                                   uint8_t *ct_out);

/*
 ML-KEM-768 decapsulation (FIPS 203 Algorithm 21): checks `dk` (FIPS 203
 §7.3) and decapsulates `ct` under it.

 Buffers: `dk_ptr`, 2400 bytes; `ct_ptr`, 1088 bytes; `ss_out`, 32
 writable bytes. A ciphertext that does not match `dk` is not an error:
 implicit rejection (FIPS 203 §6.3) returns `Ok = 0` with a pseudorandom
 shared secret derived from `z` and `ct`.

 Returns `Ok = 0` on success, `NullPointer = 10` for a NULL pointer,
 `InvalidInput = 5` when `ss_out` shares a byte with `dk` or `ct` or a
 range runs past the top of the address space,
 `NotOperational = 1` when the module is not operational,
 `AlgorithmRestricted = 6` when the active profile does not admit
 ML-KEM-768 decapsulation, and `InvalidInput = 5` when `dk` fails the
 §7.3 hash check. The shared secret is written only on success.

 # Safety

 Every non-NULL buffer must be valid for its stated length.
 */
int oxi_ml_kem_768_decapsulate(const uint8_t *dk_ptr, const uint8_t *ct_ptr, uint8_t *ss_out);

/*
 SLH-DSA-SHA2-128s key generation (FIPS 205 §10.1 Algorithm 21): draws
 `SK.seed`, `SK.prf` and `PK.seed` from the caller's DRBG handle as three
 requests of 16 bytes each, builds the pair with Algorithm 18 and runs the
 pairwise consistency test on it (FIPS 140-3 IG 10.3.A) before anything is
 written. The private key holds the three seeds; no other seed is output.

 Buffers: `pk_out`, 32 writable bytes; `sk_out`, 64 writable bytes.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when `rbg`,
   `pk_out` or `sk_out` is NULL, `InvalidInput = 5` when a range runs
   past the top of the address space.
 - `InvalidInput = 5`: an output shares a byte with the other output or
   with the handle.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   SLH-DSA-SHA2-128s key generation, or the handle's DRBG.
 - `InvalidInput = 5`: the handle was instantiated by another process, or
   was in use by a thread of another process at a `fork`.
 - `Busy = 32`: the handle is in use by another call.
 - `RbgTooWeak = 31` is not returned: it would need a DRBG below 128
   bits of security strength, and no `OxiDrbg` is.
 - The DRBG's codes: `Uninstantiated = 8` for a handle with
   no current instantiation;
   `Busy = 32` when its reseed waits too long on a seed
   path another thread holds; `EntropyUnavailable = 33` when the entropy
   source fails during that reseed, which puts the module in its error
   state; `NotOperational = 1` when the module leaves the operational
   state during the call.
 - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
   The module has entered its error state.

 On a failure nothing is written, except that a refused second copy
 zeroes the public key already copied.

 # Safety

 `rbg` must be NULL or a live handle from a `_new_rbg` function, and
 every non-NULL buffer valid for writes of its stated length.
 */
int oxi_slh_dsa_sha2_128s_keygen_rbg(OxiDrbg *rbg, uint8_t *pk_out, uint8_t *sk_out);

/*
 SLH-DSA-SHA2-128f key generation (FIPS 205 §10.1 Algorithm 21): draws
 `SK.seed`, `SK.prf` and `PK.seed` from the caller's DRBG handle as three
 requests of 16 bytes each, builds the pair with Algorithm 18 and runs the
 pairwise consistency test on it (FIPS 140-3 IG 10.3.A) before anything is
 written. The private key holds the three seeds; no other seed is output.

 Buffers: `pk_out`, 32 writable bytes; `sk_out`, 64 writable bytes.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when `rbg`,
   `pk_out` or `sk_out` is NULL, `InvalidInput = 5` when a range runs
   past the top of the address space.
 - `InvalidInput = 5`: an output shares a byte with the other output or
   with the handle.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   SLH-DSA-SHA2-128f key generation, or the handle's DRBG.
 - `InvalidInput = 5`: the handle was instantiated by another process, or
   was in use by a thread of another process at a `fork`.
 - `Busy = 32`: the handle is in use by another call.
 - `RbgTooWeak = 31` is not returned: it would need a DRBG below 128
   bits of security strength, and no `OxiDrbg` is.
 - The DRBG's codes: `Uninstantiated = 8` for a handle with
   no current instantiation;
   `Busy = 32` when its reseed waits too long on a seed
   path another thread holds; `EntropyUnavailable = 33` when the entropy
   source fails during that reseed, which puts the module in its error
   state; `NotOperational = 1` when the module leaves the operational
   state during the call.
 - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
   The module has entered its error state.

 On a failure nothing is written, except that a refused second copy
 zeroes the public key already copied.

 # Safety

 `rbg` must be NULL or a live handle from a `_new_rbg` function, and
 every non-NULL buffer valid for writes of its stated length.
 */
int oxi_slh_dsa_sha2_128f_keygen_rbg(OxiDrbg *rbg, uint8_t *pk_out, uint8_t *sk_out);

/*
 SLH-DSA-SHA2-192s key generation (FIPS 205 §10.1 Algorithm 21): draws
 `SK.seed`, `SK.prf` and `PK.seed` from the caller's DRBG handle as three
 requests of 24 bytes each, builds the pair with Algorithm 18 and runs the
 pairwise consistency test on it (FIPS 140-3 IG 10.3.A) before anything is
 written. The private key holds the three seeds; no other seed is output.

 Buffers: `pk_out`, 48 writable bytes; `sk_out`, 96 writable bytes.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when `rbg`,
   `pk_out` or `sk_out` is NULL, `InvalidInput = 5` when a range runs
   past the top of the address space.
 - `InvalidInput = 5`: an output shares a byte with the other output or
   with the handle.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   SLH-DSA-SHA2-192s key generation, or the handle's DRBG.
 - `InvalidInput = 5`: the handle was instantiated by another process, or
   was in use by a thread of another process at a `fork`.
 - `Busy = 32`: the handle is in use by another call.
 - `RbgTooWeak = 31`: the DRBG's security strength is below 192 bits;
   nothing is drawn.
 - The DRBG's codes: `Uninstantiated = 8` for a handle with
   no current instantiation;
   `Busy = 32` when its reseed waits too long on a seed
   path another thread holds; `EntropyUnavailable = 33` when the entropy
   source fails during that reseed, which puts the module in its error
   state; `NotOperational = 1` when the module leaves the operational
   state during the call.
 - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
   The module has entered its error state.

 On a failure nothing is written, except that a refused second copy
 zeroes the public key already copied.

 # Safety

 `rbg` must be NULL or a live handle from a `_new_rbg` function, and
 every non-NULL buffer valid for writes of its stated length.
 */
int oxi_slh_dsa_sha2_192s_keygen_rbg(OxiDrbg *rbg, uint8_t *pk_out, uint8_t *sk_out);

/*
 SLH-DSA-SHA2-192f key generation (FIPS 205 §10.1 Algorithm 21): draws
 `SK.seed`, `SK.prf` and `PK.seed` from the caller's DRBG handle as three
 requests of 24 bytes each, builds the pair with Algorithm 18 and runs the
 pairwise consistency test on it (FIPS 140-3 IG 10.3.A) before anything is
 written. The private key holds the three seeds; no other seed is output.

 Buffers: `pk_out`, 48 writable bytes; `sk_out`, 96 writable bytes.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when `rbg`,
   `pk_out` or `sk_out` is NULL, `InvalidInput = 5` when a range runs
   past the top of the address space.
 - `InvalidInput = 5`: an output shares a byte with the other output or
   with the handle.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   SLH-DSA-SHA2-192f key generation, or the handle's DRBG.
 - `InvalidInput = 5`: the handle was instantiated by another process, or
   was in use by a thread of another process at a `fork`.
 - `Busy = 32`: the handle is in use by another call.
 - `RbgTooWeak = 31`: the DRBG's security strength is below 192 bits;
   nothing is drawn.
 - The DRBG's codes: `Uninstantiated = 8` for a handle with
   no current instantiation;
   `Busy = 32` when its reseed waits too long on a seed
   path another thread holds; `EntropyUnavailable = 33` when the entropy
   source fails during that reseed, which puts the module in its error
   state; `NotOperational = 1` when the module leaves the operational
   state during the call.
 - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
   The module has entered its error state.

 On a failure nothing is written, except that a refused second copy
 zeroes the public key already copied.

 # Safety

 `rbg` must be NULL or a live handle from a `_new_rbg` function, and
 every non-NULL buffer valid for writes of its stated length.
 */
int oxi_slh_dsa_sha2_192f_keygen_rbg(OxiDrbg *rbg, uint8_t *pk_out, uint8_t *sk_out);

/*
 SLH-DSA-SHA2-256s key generation (FIPS 205 §10.1 Algorithm 21): draws
 `SK.seed`, `SK.prf` and `PK.seed` from the caller's DRBG handle as three
 requests of 32 bytes each, builds the pair with Algorithm 18 and runs the
 pairwise consistency test on it (FIPS 140-3 IG 10.3.A) before anything is
 written. The private key holds the three seeds; no other seed is output.

 Buffers: `pk_out`, 64 writable bytes; `sk_out`, 128 writable bytes.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when `rbg`,
   `pk_out` or `sk_out` is NULL, `InvalidInput = 5` when a range runs
   past the top of the address space.
 - `InvalidInput = 5`: an output shares a byte with the other output or
   with the handle.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   SLH-DSA-SHA2-256s key generation, or the handle's DRBG.
 - `InvalidInput = 5`: the handle was instantiated by another process, or
   was in use by a thread of another process at a `fork`.
 - `Busy = 32`: the handle is in use by another call.
 - `RbgTooWeak = 31`: the DRBG's security strength is below 256 bits;
   nothing is drawn.
 - The DRBG's codes: `Uninstantiated = 8` for a handle with
   no current instantiation;
   `Busy = 32` when its reseed waits too long on a seed
   path another thread holds; `EntropyUnavailable = 33` when the entropy
   source fails during that reseed, which puts the module in its error
   state; `NotOperational = 1` when the module leaves the operational
   state during the call.
 - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
   The module has entered its error state.

 On a failure nothing is written, except that a refused second copy
 zeroes the public key already copied.

 # Safety

 `rbg` must be NULL or a live handle from a `_new_rbg` function, and
 every non-NULL buffer valid for writes of its stated length.
 */
int oxi_slh_dsa_sha2_256s_keygen_rbg(OxiDrbg *rbg, uint8_t *pk_out, uint8_t *sk_out);

/*
 SLH-DSA-SHA2-256f key generation (FIPS 205 §10.1 Algorithm 21): draws
 `SK.seed`, `SK.prf` and `PK.seed` from the caller's DRBG handle as three
 requests of 32 bytes each, builds the pair with Algorithm 18 and runs the
 pairwise consistency test on it (FIPS 140-3 IG 10.3.A) before anything is
 written. The private key holds the three seeds; no other seed is output.

 Buffers: `pk_out`, 64 writable bytes; `sk_out`, 128 writable bytes.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when `rbg`,
   `pk_out` or `sk_out` is NULL, `InvalidInput = 5` when a range runs
   past the top of the address space.
 - `InvalidInput = 5`: an output shares a byte with the other output or
   with the handle.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   SLH-DSA-SHA2-256f key generation, or the handle's DRBG.
 - `InvalidInput = 5`: the handle was instantiated by another process, or
   was in use by a thread of another process at a `fork`.
 - `Busy = 32`: the handle is in use by another call.
 - `RbgTooWeak = 31`: the DRBG's security strength is below 256 bits;
   nothing is drawn.
 - The DRBG's codes: `Uninstantiated = 8` for a handle with
   no current instantiation;
   `Busy = 32` when its reseed waits too long on a seed
   path another thread holds; `EntropyUnavailable = 33` when the entropy
   source fails during that reseed, which puts the module in its error
   state; `NotOperational = 1` when the module leaves the operational
   state during the call.
 - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
   The module has entered its error state.

 On a failure nothing is written, except that a refused second copy
 zeroes the public key already copied.

 # Safety

 `rbg` must be NULL or a live handle from a `_new_rbg` function, and
 every non-NULL buffer valid for writes of its stated length.
 */
int oxi_slh_dsa_sha2_256f_keygen_rbg(OxiDrbg *rbg, uint8_t *pk_out, uint8_t *sk_out);

/*
 SLH-DSA-SHAKE-128s key generation (FIPS 205 §10.1 Algorithm 21): draws
 `SK.seed`, `SK.prf` and `PK.seed` from the caller's DRBG handle as three
 requests of 16 bytes each, builds the pair with Algorithm 18 and runs the
 pairwise consistency test on it (FIPS 140-3 IG 10.3.A) before anything is
 written. The private key holds the three seeds; no other seed is output.

 Buffers: `pk_out`, 32 writable bytes; `sk_out`, 64 writable bytes.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when `rbg`,
   `pk_out` or `sk_out` is NULL, `InvalidInput = 5` when a range runs
   past the top of the address space.
 - `InvalidInput = 5`: an output shares a byte with the other output or
   with the handle.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   SLH-DSA-SHAKE-128s key generation, or the handle's DRBG.
 - `InvalidInput = 5`: the handle was instantiated by another process, or
   was in use by a thread of another process at a `fork`.
 - `Busy = 32`: the handle is in use by another call.
 - `RbgTooWeak = 31` is not returned: it would need a DRBG below 128
   bits of security strength, and no `OxiDrbg` is.
 - The DRBG's codes: `Uninstantiated = 8` for a handle with
   no current instantiation;
   `Busy = 32` when its reseed waits too long on a seed
   path another thread holds; `EntropyUnavailable = 33` when the entropy
   source fails during that reseed, which puts the module in its error
   state; `NotOperational = 1` when the module leaves the operational
   state during the call.
 - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
   The module has entered its error state.

 On a failure nothing is written, except that a refused second copy
 zeroes the public key already copied.

 # Safety

 `rbg` must be NULL or a live handle from a `_new_rbg` function, and
 every non-NULL buffer valid for writes of its stated length.
 */
int oxi_slh_dsa_shake_128s_keygen_rbg(OxiDrbg *rbg, uint8_t *pk_out, uint8_t *sk_out);

/*
 SLH-DSA-SHAKE-128f key generation (FIPS 205 §10.1 Algorithm 21): draws
 `SK.seed`, `SK.prf` and `PK.seed` from the caller's DRBG handle as three
 requests of 16 bytes each, builds the pair with Algorithm 18 and runs the
 pairwise consistency test on it (FIPS 140-3 IG 10.3.A) before anything is
 written. The private key holds the three seeds; no other seed is output.

 Buffers: `pk_out`, 32 writable bytes; `sk_out`, 64 writable bytes.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when `rbg`,
   `pk_out` or `sk_out` is NULL, `InvalidInput = 5` when a range runs
   past the top of the address space.
 - `InvalidInput = 5`: an output shares a byte with the other output or
   with the handle.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   SLH-DSA-SHAKE-128f key generation, or the handle's DRBG.
 - `InvalidInput = 5`: the handle was instantiated by another process, or
   was in use by a thread of another process at a `fork`.
 - `Busy = 32`: the handle is in use by another call.
 - `RbgTooWeak = 31` is not returned: it would need a DRBG below 128
   bits of security strength, and no `OxiDrbg` is.
 - The DRBG's codes: `Uninstantiated = 8` for a handle with
   no current instantiation;
   `Busy = 32` when its reseed waits too long on a seed
   path another thread holds; `EntropyUnavailable = 33` when the entropy
   source fails during that reseed, which puts the module in its error
   state; `NotOperational = 1` when the module leaves the operational
   state during the call.
 - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
   The module has entered its error state.

 On a failure nothing is written, except that a refused second copy
 zeroes the public key already copied.

 # Safety

 `rbg` must be NULL or a live handle from a `_new_rbg` function, and
 every non-NULL buffer valid for writes of its stated length.
 */
int oxi_slh_dsa_shake_128f_keygen_rbg(OxiDrbg *rbg, uint8_t *pk_out, uint8_t *sk_out);

/*
 SLH-DSA-SHAKE-192s key generation (FIPS 205 §10.1 Algorithm 21): draws
 `SK.seed`, `SK.prf` and `PK.seed` from the caller's DRBG handle as three
 requests of 24 bytes each, builds the pair with Algorithm 18 and runs the
 pairwise consistency test on it (FIPS 140-3 IG 10.3.A) before anything is
 written. The private key holds the three seeds; no other seed is output.

 Buffers: `pk_out`, 48 writable bytes; `sk_out`, 96 writable bytes.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when `rbg`,
   `pk_out` or `sk_out` is NULL, `InvalidInput = 5` when a range runs
   past the top of the address space.
 - `InvalidInput = 5`: an output shares a byte with the other output or
   with the handle.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   SLH-DSA-SHAKE-192s key generation, or the handle's DRBG.
 - `InvalidInput = 5`: the handle was instantiated by another process, or
   was in use by a thread of another process at a `fork`.
 - `Busy = 32`: the handle is in use by another call.
 - `RbgTooWeak = 31`: the DRBG's security strength is below 192 bits;
   nothing is drawn.
 - The DRBG's codes: `Uninstantiated = 8` for a handle with
   no current instantiation;
   `Busy = 32` when its reseed waits too long on a seed
   path another thread holds; `EntropyUnavailable = 33` when the entropy
   source fails during that reseed, which puts the module in its error
   state; `NotOperational = 1` when the module leaves the operational
   state during the call.
 - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
   The module has entered its error state.

 On a failure nothing is written, except that a refused second copy
 zeroes the public key already copied.

 # Safety

 `rbg` must be NULL or a live handle from a `_new_rbg` function, and
 every non-NULL buffer valid for writes of its stated length.
 */
int oxi_slh_dsa_shake_192s_keygen_rbg(OxiDrbg *rbg, uint8_t *pk_out, uint8_t *sk_out);

/*
 SLH-DSA-SHAKE-192f key generation (FIPS 205 §10.1 Algorithm 21): draws
 `SK.seed`, `SK.prf` and `PK.seed` from the caller's DRBG handle as three
 requests of 24 bytes each, builds the pair with Algorithm 18 and runs the
 pairwise consistency test on it (FIPS 140-3 IG 10.3.A) before anything is
 written. The private key holds the three seeds; no other seed is output.

 Buffers: `pk_out`, 48 writable bytes; `sk_out`, 96 writable bytes.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when `rbg`,
   `pk_out` or `sk_out` is NULL, `InvalidInput = 5` when a range runs
   past the top of the address space.
 - `InvalidInput = 5`: an output shares a byte with the other output or
   with the handle.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   SLH-DSA-SHAKE-192f key generation, or the handle's DRBG.
 - `InvalidInput = 5`: the handle was instantiated by another process, or
   was in use by a thread of another process at a `fork`.
 - `Busy = 32`: the handle is in use by another call.
 - `RbgTooWeak = 31`: the DRBG's security strength is below 192 bits;
   nothing is drawn.
 - The DRBG's codes: `Uninstantiated = 8` for a handle with
   no current instantiation;
   `Busy = 32` when its reseed waits too long on a seed
   path another thread holds; `EntropyUnavailable = 33` when the entropy
   source fails during that reseed, which puts the module in its error
   state; `NotOperational = 1` when the module leaves the operational
   state during the call.
 - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
   The module has entered its error state.

 On a failure nothing is written, except that a refused second copy
 zeroes the public key already copied.

 # Safety

 `rbg` must be NULL or a live handle from a `_new_rbg` function, and
 every non-NULL buffer valid for writes of its stated length.
 */
int oxi_slh_dsa_shake_192f_keygen_rbg(OxiDrbg *rbg, uint8_t *pk_out, uint8_t *sk_out);

/*
 SLH-DSA-SHAKE-256s key generation (FIPS 205 §10.1 Algorithm 21): draws
 `SK.seed`, `SK.prf` and `PK.seed` from the caller's DRBG handle as three
 requests of 32 bytes each, builds the pair with Algorithm 18 and runs the
 pairwise consistency test on it (FIPS 140-3 IG 10.3.A) before anything is
 written. The private key holds the three seeds; no other seed is output.

 Buffers: `pk_out`, 64 writable bytes; `sk_out`, 128 writable bytes.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when `rbg`,
   `pk_out` or `sk_out` is NULL, `InvalidInput = 5` when a range runs
   past the top of the address space.
 - `InvalidInput = 5`: an output shares a byte with the other output or
   with the handle.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   SLH-DSA-SHAKE-256s key generation, or the handle's DRBG.
 - `InvalidInput = 5`: the handle was instantiated by another process, or
   was in use by a thread of another process at a `fork`.
 - `Busy = 32`: the handle is in use by another call.
 - `RbgTooWeak = 31`: the DRBG's security strength is below 256 bits;
   nothing is drawn.
 - The DRBG's codes: `Uninstantiated = 8` for a handle with
   no current instantiation;
   `Busy = 32` when its reseed waits too long on a seed
   path another thread holds; `EntropyUnavailable = 33` when the entropy
   source fails during that reseed, which puts the module in its error
   state; `NotOperational = 1` when the module leaves the operational
   state during the call.
 - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
   The module has entered its error state.

 On a failure nothing is written, except that a refused second copy
 zeroes the public key already copied.

 # Safety

 `rbg` must be NULL or a live handle from a `_new_rbg` function, and
 every non-NULL buffer valid for writes of its stated length.
 */
int oxi_slh_dsa_shake_256s_keygen_rbg(OxiDrbg *rbg, uint8_t *pk_out, uint8_t *sk_out);

/*
 SLH-DSA-SHAKE-256f key generation (FIPS 205 §10.1 Algorithm 21): draws
 `SK.seed`, `SK.prf` and `PK.seed` from the caller's DRBG handle as three
 requests of 32 bytes each, builds the pair with Algorithm 18 and runs the
 pairwise consistency test on it (FIPS 140-3 IG 10.3.A) before anything is
 written. The private key holds the three seeds; no other seed is output.

 Buffers: `pk_out`, 64 writable bytes; `sk_out`, 128 writable bytes.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - Each pointer, in parameter order: `NullPointer = 10` when `rbg`,
   `pk_out` or `sk_out` is NULL, `InvalidInput = 5` when a range runs
   past the top of the address space.
 - `InvalidInput = 5`: an output shares a byte with the other output or
   with the handle.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   SLH-DSA-SHAKE-256f key generation, or the handle's DRBG.
 - `InvalidInput = 5`: the handle was instantiated by another process, or
   was in use by a thread of another process at a `fork`.
 - `Busy = 32`: the handle is in use by another call.
 - `RbgTooWeak = 31`: the DRBG's security strength is below 256 bits;
   nothing is drawn.
 - The DRBG's codes: `Uninstantiated = 8` for a handle with
   no current instantiation;
   `Busy = 32` when its reseed waits too long on a seed
   path another thread holds; `EntropyUnavailable = 33` when the entropy
   source fails during that reseed, which puts the module in its error
   state; `NotOperational = 1` when the module leaves the operational
   state during the call.
 - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
   The module has entered its error state.

 On a failure nothing is written, except that a refused second copy
 zeroes the public key already copied.

 # Safety

 `rbg` must be NULL or a live handle from a `_new_rbg` function, and
 every non-NULL buffer valid for writes of its stated length.
 */
int oxi_slh_dsa_shake_256f_keygen_rbg(OxiDrbg *rbg, uint8_t *pk_out, uint8_t *sk_out);

/*
 Generate an SLH-DSA-SHA2-256s key pair from a 96-byte
 caller-supplied seed (FIPS 205 §9.1 Algorithm 18), and run the
 pairwise consistency test on it (FIPS 140-3 IG 10.3.A) before anything
 is written.

 Deprecated: use [`oxi_slh_dsa_sha2_256s_keygen_rbg`], which draws the
 seeds inside the module (FIPS 205 §10.1 Algorithm 21). FIPS 205 §9
 requires the module to generate the seeds, so this function is not the
 approved key generation service. It is removed at ABI 5, the next ABI
 number.

 Reads exactly 96 bytes from `xi_ptr`, internally framed as
 `SK.seed ‖ SK.prf ‖ PK.seed`. Writes the 64-byte public key
 into `pk_out` and the 128-byte secret key into `sk_out`. The three
 32-byte components have distinct roles and are not interchangeable:
 SK.seed derives the secret values, SK.prf keys the message
 randomizer, and PK.seed separates the hash calls of one key pair
 from another's (FIPS 205 §9.1).

 Returns `OxiResult::Ok = 0` on success, `NullPointer = 10` for a NULL
 pointer, `NotOperational = 1` when the module is not operational,
 `AlgorithmRestricted = 6` when the active profile does not admit
 SLH-DSA-SHA2-256s key generation, and `ConditionalTestFailed = 3` when
 the pairwise consistency test fails, which puts the module in its error
 state. On a failure nothing is written, except that a refused second
 copy zeroes the public key already copied.

 # Safety

 Each non-NULL pointer must be valid: `xi_ptr` for reads of 96 bytes,
 `pk_out` for writes of 64 bytes and `sk_out` for writes of 128 bytes.
 */
int oxi_slh_dsa_sha2_256s_keygen(const uint8_t *xi_ptr, uint8_t *pk_out, uint8_t *sk_out);

/*
 Sign a message with SLH-DSA-SHA2-256s (FIPS 205 §10.2.1 Algorithm 22,
 external `slh_sign`).

 Reads exactly 128 bytes from `sk_ptr`, `msg_len` bytes from `msg_ptr`,
 and `ctx_len` bytes from `ctx_ptr`. Writes the 29 792-byte signature into
 `sig_out`. Pass `ctx_len = 0` (with any `ctx_ptr`) for the empty context.

 Signing is the deterministic variant (opt_rand = PK.seed in FIPS 205
 Algorithm 19, `slh_sign_internal`): the same `(sk, msg, ctx)` gives the
 same signature on every call.

 Returns `Ok = 0` on success, otherwise:
 - `NullPointer = 10`: `sk_ptr` or `sig_out` is NULL, or `msg_ptr` or
   `ctx_ptr` is NULL with a non-zero length.
 - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`, or
   `ctx_len` exceeds 255 (FIPS 205 §10.2.1).
 - `NotOperational = 1`: the module is not operational, or leaves the
   operational state before the signature is copied out.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   SLH-DSA-SHA2-256s signing.

 The signature is written only on success.

 # Safety

 Each non-NULL pointer must be valid: `sk_ptr` for reads of 128 bytes,
 `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes, and `sig_out`
 for writes of 29 792 bytes.
 */
int oxi_slh_dsa_sha2_256s_sign(const uint8_t *sk_ptr,
                               const uint8_t *msg_ptr,
                               uintptr_t msg_len,
                               const uint8_t *ctx_ptr,
                               uintptr_t ctx_len,
                               uint8_t *sig_out);

/*
 Verify an SLH-DSA-SHA2-256s signature (FIPS 205 §10.3 Algorithm 24,
 external `slh_verify`).

 Reads exactly 64 bytes from `pk_ptr`, `msg_len` bytes from `msg_ptr`,
 `ctx_len` bytes from `ctx_ptr`, and 29 792 bytes from `sig_ptr`. Pass
 `ctx_len = 0` for the empty context.

 Returns `Ok = 0` for a valid signature, otherwise:
 - `NullPointer = 10`: `pk_ptr` or `sig_ptr` is NULL, or `msg_ptr` or
   `ctx_ptr` is NULL with a non-zero length.
 - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   SLH-DSA-SHA2-256s verification.
 - `TagMismatch = 22`: the signature does not verify, or `ctx_len`
   exceeds 255 (FIPS 205 §10.3).

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 64 bytes,
 `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes and `sig_ptr`
 of 29 792 bytes.
 */
int oxi_slh_dsa_sha2_256s_verify(const uint8_t *pk_ptr,
                                 const uint8_t *msg_ptr,
                                 uintptr_t msg_len,
                                 const uint8_t *ctx_ptr,
                                 uintptr_t ctx_len,
                                 const uint8_t *sig_ptr);

/*
 Generate an SLH-DSA-SHA2-128s key pair from a 48-byte caller-supplied
 seed `SK.seed ‖ SK.prf ‖ PK.seed` (FIPS 205 §9.1 Algorithm 18; n=16;
 pk=32, sk=64), and run the pairwise consistency test on it (FIPS 140-3
 IG 10.3.A) before anything is written.

 Deprecated: use [`oxi_slh_dsa_sha2_128s_keygen_rbg`], which draws the
 seeds inside the module (FIPS 205 §10.1 Algorithm 21). FIPS 205 §9
 requires the module to generate the seeds, so this function is not the
 approved key generation service. It is removed at ABI 5, the next ABI
 number.

 Returns `Ok = 0` on success, `NullPointer = 10` for a NULL pointer,
 `NotOperational = 1` when the module is not operational,
 `AlgorithmRestricted = 6` when the active profile does not admit
 SLH-DSA-SHA2-128s key generation, and `ConditionalTestFailed = 3` when
 the pairwise consistency test fails, which puts the module in its error
 state. On a failure nothing is written, except that a refused second
 copy zeroes the public key already copied.

 # Safety

 Each non-NULL pointer must be valid: `xi_ptr` for reads of 48 bytes,
 `pk_out` for writes of 32 bytes and `sk_out` for writes of 64 bytes.
 */
int oxi_slh_dsa_sha2_128s_keygen(const uint8_t *xi_ptr, uint8_t *pk_out, uint8_t *sk_out);

/*
 Sign a message with SLH-DSA-SHA2-128s (FIPS 205 §10.2.1 Algorithm 22,
 external `slh_sign`).

 Reads exactly 64 bytes from `sk_ptr`, `msg_len` bytes from `msg_ptr`,
 and `ctx_len` bytes from `ctx_ptr`. Writes the 7 856-byte signature into
 `sig_out`. Pass `ctx_len = 0` (with any `ctx_ptr`) for the empty context.

 Signing is the deterministic variant (opt_rand = PK.seed in FIPS 205
 Algorithm 19, `slh_sign_internal`): the same `(sk, msg, ctx)` gives the
 same signature on every call.

 Returns `Ok = 0` on success, otherwise:
 - `NullPointer = 10`: `sk_ptr` or `sig_out` is NULL, or `msg_ptr` or
   `ctx_ptr` is NULL with a non-zero length.
 - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`, or
   `ctx_len` exceeds 255 (FIPS 205 §10.2.1).
 - `NotOperational = 1`: the module is not operational, or leaves the
   operational state before the signature is copied out.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   SLH-DSA-SHA2-128s signing.

 The signature is written only on success.

 # Safety

 Each non-NULL pointer must be valid: `sk_ptr` for reads of 64 bytes,
 `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes, and `sig_out`
 for writes of 7 856 bytes.
 */
int oxi_slh_dsa_sha2_128s_sign(const uint8_t *sk_ptr,
                               const uint8_t *msg_ptr,
                               uintptr_t msg_len,
                               const uint8_t *ctx_ptr,
                               uintptr_t ctx_len,
                               uint8_t *sig_out);

/*
 Verify an SLH-DSA-SHA2-128s signature (FIPS 205 §10.3 Algorithm 24,
 external `slh_verify`).

 Reads exactly 32 bytes from `pk_ptr`, `msg_len` bytes from `msg_ptr`,
 `ctx_len` bytes from `ctx_ptr`, and 7 856 bytes from `sig_ptr`. Pass
 `ctx_len = 0` for the empty context.

 Returns `Ok = 0` for a valid signature, otherwise:
 - `NullPointer = 10`: `pk_ptr` or `sig_ptr` is NULL, or `msg_ptr` or
   `ctx_ptr` is NULL with a non-zero length.
 - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   SLH-DSA-SHA2-128s verification.
 - `TagMismatch = 22`: the signature does not verify, or `ctx_len`
   exceeds 255 (FIPS 205 §10.3).

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 32 bytes,
 `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes and `sig_ptr`
 of 7 856 bytes.
 */
int oxi_slh_dsa_sha2_128s_verify(const uint8_t *pk_ptr,
                                 const uint8_t *msg_ptr,
                                 uintptr_t msg_len,
                                 const uint8_t *ctx_ptr,
                                 uintptr_t ctx_len,
                                 const uint8_t *sig_ptr);

/*
 Generate an SLH-DSA-SHA2-128f key pair from a 48-byte caller-supplied
 seed `SK.seed ‖ SK.prf ‖ PK.seed` (FIPS 205 §9.1 Algorithm 18; n=16,
 fast variant; pk=32, sk=64), and run the pairwise consistency test on it
 (FIPS 140-3 IG 10.3.A) before anything is written.

 Deprecated: use [`oxi_slh_dsa_sha2_128f_keygen_rbg`], which draws the
 seeds inside the module (FIPS 205 §10.1 Algorithm 21). FIPS 205 §9
 requires the module to generate the seeds, so this function is not the
 approved key generation service. It is removed at ABI 5, the next ABI
 number.

 Returns `Ok = 0` on success, `NullPointer = 10` for a NULL pointer,
 `NotOperational = 1` when the module is not operational,
 `AlgorithmRestricted = 6` when the active profile does not admit
 SLH-DSA-SHA2-128f key generation, and `ConditionalTestFailed = 3` when
 the pairwise consistency test fails, which puts the module in its error
 state. On a failure nothing is written, except that a refused second
 copy zeroes the public key already copied.

 # Safety

 Each non-NULL pointer must be valid: `xi_ptr` for reads of 48 bytes,
 `pk_out` for writes of 32 bytes and `sk_out` for writes of 64 bytes.
 */
int oxi_slh_dsa_sha2_128f_keygen(const uint8_t *xi_ptr, uint8_t *pk_out, uint8_t *sk_out);

/*
 Sign a message with SLH-DSA-SHA2-128f (FIPS 205 §10.2.1 Algorithm 22,
 external `slh_sign`).

 Reads exactly 64 bytes from `sk_ptr`, `msg_len` bytes from `msg_ptr`,
 and `ctx_len` bytes from `ctx_ptr`. Writes the 17 088-byte signature
 into `sig_out`. Pass `ctx_len = 0` (with any `ctx_ptr`) for the empty
 context.

 Signing is the deterministic variant (opt_rand = PK.seed in FIPS 205
 Algorithm 19, `slh_sign_internal`): the same `(sk, msg, ctx)` gives the
 same signature on every call.

 Returns `Ok = 0` on success, otherwise:
 - `NullPointer = 10`: `sk_ptr` or `sig_out` is NULL, or `msg_ptr` or
   `ctx_ptr` is NULL with a non-zero length.
 - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`, or
   `ctx_len` exceeds 255 (FIPS 205 §10.2.1).
 - `NotOperational = 1`: the module is not operational, or leaves the
   operational state before the signature is copied out.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   SLH-DSA-SHA2-128f signing.

 The signature is written only on success.

 # Safety

 Each non-NULL pointer must be valid: `sk_ptr` for reads of 64 bytes,
 `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes, and `sig_out`
 for writes of 17 088 bytes.
 */
int oxi_slh_dsa_sha2_128f_sign(const uint8_t *sk_ptr,
                               const uint8_t *msg_ptr,
                               uintptr_t msg_len,
                               const uint8_t *ctx_ptr,
                               uintptr_t ctx_len,
                               uint8_t *sig_out);

/*
 Verify an SLH-DSA-SHA2-128f signature (FIPS 205 §10.3 Algorithm 24,
 external `slh_verify`).

 Reads exactly 32 bytes from `pk_ptr`, `msg_len` bytes from `msg_ptr`,
 `ctx_len` bytes from `ctx_ptr`, and 17 088 bytes from `sig_ptr`. Pass
 `ctx_len = 0` for the empty context.

 Returns `Ok = 0` for a valid signature, otherwise:
 - `NullPointer = 10`: `pk_ptr` or `sig_ptr` is NULL, or `msg_ptr` or
   `ctx_ptr` is NULL with a non-zero length.
 - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   SLH-DSA-SHA2-128f verification.
 - `TagMismatch = 22`: the signature does not verify, or `ctx_len`
   exceeds 255 (FIPS 205 §10.3).

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 32 bytes,
 `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes and `sig_ptr`
 of 17 088 bytes.
 */
int oxi_slh_dsa_sha2_128f_verify(const uint8_t *pk_ptr,
                                 const uint8_t *msg_ptr,
                                 uintptr_t msg_len,
                                 const uint8_t *ctx_ptr,
                                 uintptr_t ctx_len,
                                 const uint8_t *sig_ptr);

/*
 Generate an SLH-DSA-SHA2-192s key pair from a 72-byte caller-supplied
 seed (FIPS 205 §9.1 Algorithm 18; n=24), and run the pairwise
 consistency test on it (FIPS 140-3 IG 10.3.A) before anything is
 written.

 Deprecated: use [`oxi_slh_dsa_sha2_192s_keygen_rbg`], which draws the
 seeds inside the module (FIPS 205 §10.1 Algorithm 21). FIPS 205 §9
 requires the module to generate the seeds, so this function is not the
 approved key generation service. It is removed at ABI 5, the next ABI
 number.

 Reads 72 bytes from `xi_ptr` (`SK.seed ‖ SK.prf ‖ PK.seed`,
 3 × 24 bytes). Writes the 48-byte pk into `pk_out` and the
 96-byte sk into `sk_out`.

 Returns `Ok = 0` on success, `NullPointer = 10` for a NULL pointer,
 `NotOperational = 1` when the module is not operational,
 `AlgorithmRestricted = 6` when the active profile does not admit
 SLH-DSA-SHA2-192s key generation, and `ConditionalTestFailed = 3` when
 the pairwise consistency test fails, which puts the module in its error
 state. On a failure nothing is written, except that a refused second
 copy zeroes the public key already copied.

 # Safety

 Each non-NULL pointer must be valid: `xi_ptr` for reads of 72 bytes,
 `pk_out` for writes of 48 bytes and `sk_out` for writes of 96 bytes.
 */
int oxi_slh_dsa_sha2_192s_keygen(const uint8_t *xi_ptr, uint8_t *pk_out, uint8_t *sk_out);

/*
 Sign a message with SLH-DSA-SHA2-192s (FIPS 205 §10.2.1 Algorithm 22,
 external `slh_sign`).

 Reads exactly 96 bytes from `sk_ptr`, `msg_len` bytes from `msg_ptr`,
 and `ctx_len` bytes from `ctx_ptr`. Writes the 16 224-byte signature
 into `sig_out`. Pass `ctx_len = 0` (with any `ctx_ptr`) for the empty
 context.

 Signing is the deterministic variant (opt_rand = PK.seed in FIPS 205
 Algorithm 19, `slh_sign_internal`): the same `(sk, msg, ctx)` gives the
 same signature on every call.

 Returns `Ok = 0` on success, otherwise:
 - `NullPointer = 10`: `sk_ptr` or `sig_out` is NULL, or `msg_ptr` or
   `ctx_ptr` is NULL with a non-zero length.
 - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`, or
   `ctx_len` exceeds 255 (FIPS 205 §10.2.1).
 - `NotOperational = 1`: the module is not operational, or leaves the
   operational state before the signature is copied out.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   SLH-DSA-SHA2-192s signing.

 The signature is written only on success.

 # Safety

 Each non-NULL pointer must be valid: `sk_ptr` for reads of 96 bytes,
 `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes, and `sig_out`
 for writes of 16 224 bytes.
 */
int oxi_slh_dsa_sha2_192s_sign(const uint8_t *sk_ptr,
                               const uint8_t *msg_ptr,
                               uintptr_t msg_len,
                               const uint8_t *ctx_ptr,
                               uintptr_t ctx_len,
                               uint8_t *sig_out);

/*
 Verify an SLH-DSA-SHA2-192s signature (FIPS 205 §10.3 Algorithm 24,
 external `slh_verify`).

 Reads exactly 48 bytes from `pk_ptr`, `msg_len` bytes from `msg_ptr`,
 `ctx_len` bytes from `ctx_ptr`, and 16 224 bytes from `sig_ptr`. Pass
 `ctx_len = 0` for the empty context.

 Returns `Ok = 0` for a valid signature, otherwise:
 - `NullPointer = 10`: `pk_ptr` or `sig_ptr` is NULL, or `msg_ptr` or
   `ctx_ptr` is NULL with a non-zero length.
 - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   SLH-DSA-SHA2-192s verification.
 - `TagMismatch = 22`: the signature does not verify, or `ctx_len`
   exceeds 255 (FIPS 205 §10.3).

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
 `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes and `sig_ptr`
 of 16 224 bytes.
 */
int oxi_slh_dsa_sha2_192s_verify(const uint8_t *pk_ptr,
                                 const uint8_t *msg_ptr,
                                 uintptr_t msg_len,
                                 const uint8_t *ctx_ptr,
                                 uintptr_t ctx_len,
                                 const uint8_t *sig_ptr);

/*
 Generate an SLH-DSA-SHA2-192f key pair from a 72-byte caller-supplied
 seed `SK.seed ‖ SK.prf ‖ PK.seed` (FIPS 205 §9.1 Algorithm 18; n=24,
 fast variant), and run the pairwise consistency test on it (FIPS 140-3
 IG 10.3.A) before anything is written.

 Deprecated: use [`oxi_slh_dsa_sha2_192f_keygen_rbg`], which draws the
 seeds inside the module (FIPS 205 §10.1 Algorithm 21). FIPS 205 §9
 requires the module to generate the seeds, so this function is not the
 approved key generation service. It is removed at ABI 5, the next ABI
 number.

 Buffers: `xi_ptr`, 72 bytes; `pk_out`, 48 writable bytes; `sk_out`, 96
 writable bytes.

 Returns `Ok = 0` on success, `NullPointer = 10` for a NULL pointer,
 `NotOperational = 1` when the module is not operational,
 `AlgorithmRestricted = 6` when the active profile does not admit
 SLH-DSA-SHA2-192f key generation, and `ConditionalTestFailed = 3` when
 the pairwise consistency test fails, which puts the module in its error
 state. On a failure nothing is written, except that a refused second
 copy zeroes the public key already copied.

 # Safety

 Each non-NULL pointer must be valid: `xi_ptr` for reads of 72 bytes,
 `pk_out` for writes of 48 bytes and `sk_out` for writes of 96 bytes.
 */
int oxi_slh_dsa_sha2_192f_keygen(const uint8_t *xi_ptr, uint8_t *pk_out, uint8_t *sk_out);

/*
 Sign a message with SLH-DSA-SHA2-192f (FIPS 205 §10.2.1 Algorithm 22,
 external `slh_sign`).

 Reads exactly 96 bytes from `sk_ptr`, `msg_len` bytes from `msg_ptr`,
 and `ctx_len` bytes from `ctx_ptr`. Writes the 35 664-byte signature
 into `sig_out`. Pass `ctx_len = 0` (with any `ctx_ptr`) for the empty
 context.

 Signing is the deterministic variant (opt_rand = PK.seed in FIPS 205
 Algorithm 19, `slh_sign_internal`): the same `(sk, msg, ctx)` gives the
 same signature on every call.

 Returns `Ok = 0` on success, otherwise:
 - `NullPointer = 10`: `sk_ptr` or `sig_out` is NULL, or `msg_ptr` or
   `ctx_ptr` is NULL with a non-zero length.
 - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`, or
   `ctx_len` exceeds 255 (FIPS 205 §10.2.1).
 - `NotOperational = 1`: the module is not operational, or leaves the
   operational state before the signature is copied out.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   SLH-DSA-SHA2-192f signing.

 The signature is written only on success.

 # Safety

 Each non-NULL pointer must be valid: `sk_ptr` for reads of 96 bytes,
 `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes, and `sig_out`
 for writes of 35 664 bytes.
 */
int oxi_slh_dsa_sha2_192f_sign(const uint8_t *sk_ptr,
                               const uint8_t *msg_ptr,
                               uintptr_t msg_len,
                               const uint8_t *ctx_ptr,
                               uintptr_t ctx_len,
                               uint8_t *sig_out);

/*
 Verify an SLH-DSA-SHA2-192f signature (FIPS 205 §10.3 Algorithm 24,
 external `slh_verify`).

 Reads exactly 48 bytes from `pk_ptr`, `msg_len` bytes from `msg_ptr`,
 `ctx_len` bytes from `ctx_ptr`, and 35 664 bytes from `sig_ptr`. Pass
 `ctx_len = 0` for the empty context.

 Returns `Ok = 0` for a valid signature, otherwise:
 - `NullPointer = 10`: `pk_ptr` or `sig_ptr` is NULL, or `msg_ptr` or
   `ctx_ptr` is NULL with a non-zero length.
 - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   SLH-DSA-SHA2-192f verification.
 - `TagMismatch = 22`: the signature does not verify, or `ctx_len`
   exceeds 255 (FIPS 205 §10.3).

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
 `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes and `sig_ptr`
 of 35 664 bytes.
 */
int oxi_slh_dsa_sha2_192f_verify(const uint8_t *pk_ptr,
                                 const uint8_t *msg_ptr,
                                 uintptr_t msg_len,
                                 const uint8_t *ctx_ptr,
                                 uintptr_t ctx_len,
                                 const uint8_t *sig_ptr);

/*
 Generate an SLH-DSA-SHA2-256f key pair from a 96-byte caller-supplied
 seed `SK.seed ‖ SK.prf ‖ PK.seed` (FIPS 205 §9.1 Algorithm 18; n=32,
 fast variant), and run the pairwise consistency test on it (FIPS 140-3
 IG 10.3.A) before anything is written.

 Deprecated: use [`oxi_slh_dsa_sha2_256f_keygen_rbg`], which draws the
 seeds inside the module (FIPS 205 §10.1 Algorithm 21). FIPS 205 §9
 requires the module to generate the seeds, so this function is not the
 approved key generation service. It is removed at ABI 5, the next ABI
 number.

 Buffers: `xi_ptr`, 96 bytes; `pk_out`, 64 writable bytes; `sk_out`, 128
 writable bytes.

 Returns `Ok = 0` on success, `NullPointer = 10` for a NULL pointer,
 `NotOperational = 1` when the module is not operational,
 `AlgorithmRestricted = 6` when the active profile does not admit
 SLH-DSA-SHA2-256f key generation, and `ConditionalTestFailed = 3` when
 the pairwise consistency test fails, which puts the module in its error
 state. On a failure nothing is written, except that a refused second
 copy zeroes the public key already copied.

 # Safety

 Each non-NULL pointer must be valid: `xi_ptr` for reads of 96 bytes,
 `pk_out` for writes of 64 bytes and `sk_out` for writes of 128 bytes.
 */
int oxi_slh_dsa_sha2_256f_keygen(const uint8_t *xi_ptr, uint8_t *pk_out, uint8_t *sk_out);

/*
 Sign a message with SLH-DSA-SHA2-256f (FIPS 205 §10.2.1 Algorithm 22,
 external `slh_sign`).

 Reads exactly 128 bytes from `sk_ptr`, `msg_len` bytes from `msg_ptr`,
 and `ctx_len` bytes from `ctx_ptr`. Writes the 49 856-byte signature
 into `sig_out`. Pass `ctx_len = 0` (with any `ctx_ptr`) for the empty
 context.

 Signing is the deterministic variant (opt_rand = PK.seed in FIPS 205
 Algorithm 19, `slh_sign_internal`): the same `(sk, msg, ctx)` gives the
 same signature on every call.

 Returns `Ok = 0` on success, otherwise:
 - `NullPointer = 10`: `sk_ptr` or `sig_out` is NULL, or `msg_ptr` or
   `ctx_ptr` is NULL with a non-zero length.
 - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`, or
   `ctx_len` exceeds 255 (FIPS 205 §10.2.1).
 - `NotOperational = 1`: the module is not operational, or leaves the
   operational state before the signature is copied out.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   SLH-DSA-SHA2-256f signing.

 The signature is written only on success.

 # Safety

 Each non-NULL pointer must be valid: `sk_ptr` for reads of 128 bytes,
 `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes, and `sig_out`
 for writes of 49 856 bytes.
 */
int oxi_slh_dsa_sha2_256f_sign(const uint8_t *sk_ptr,
                               const uint8_t *msg_ptr,
                               uintptr_t msg_len,
                               const uint8_t *ctx_ptr,
                               uintptr_t ctx_len,
                               uint8_t *sig_out);

/*
 Verify an SLH-DSA-SHA2-256f signature (FIPS 205 §10.3 Algorithm 24,
 external `slh_verify`).

 Reads exactly 64 bytes from `pk_ptr`, `msg_len` bytes from `msg_ptr`,
 `ctx_len` bytes from `ctx_ptr`, and 49 856 bytes from `sig_ptr`. Pass
 `ctx_len = 0` for the empty context.

 Returns `Ok = 0` for a valid signature, otherwise:
 - `NullPointer = 10`: `pk_ptr` or `sig_ptr` is NULL, or `msg_ptr` or
   `ctx_ptr` is NULL with a non-zero length.
 - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   SLH-DSA-SHA2-256f verification.
 - `TagMismatch = 22`: the signature does not verify, or `ctx_len`
   exceeds 255 (FIPS 205 §10.3).

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 64 bytes,
 `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes and `sig_ptr`
 of 49 856 bytes.
 */
int oxi_slh_dsa_sha2_256f_verify(const uint8_t *pk_ptr,
                                 const uint8_t *msg_ptr,
                                 uintptr_t msg_len,
                                 const uint8_t *ctx_ptr,
                                 uintptr_t ctx_len,
                                 const uint8_t *sig_ptr);

/*
 Generate an SLH-DSA-SHAKE-128s key pair from a 48-byte caller-supplied
 seed `SK.seed ‖ SK.prf ‖ PK.seed` (FIPS 205 §9.1 Algorithm 18; n=16),
 and run the pairwise consistency test on it (FIPS 140-3 IG 10.3.A)
 before anything is written.

 Deprecated: use [`oxi_slh_dsa_shake_128s_keygen_rbg`], which draws the
 seeds inside the module (FIPS 205 §10.1 Algorithm 21). FIPS 205 §9
 requires the module to generate the seeds, so this function is not the
 approved key generation service. It is removed at ABI 5, the next ABI
 number.

 Buffers: `xi_ptr`, 48 bytes; `pk_out`, 32 writable bytes; `sk_out`, 64
 writable bytes.

 Returns `Ok = 0` on success, `NullPointer = 10` for a NULL pointer,
 `NotOperational = 1` when the module is not operational,
 `AlgorithmRestricted = 6` when the active profile does not admit
 SLH-DSA-SHAKE-128s key generation, and `ConditionalTestFailed = 3` when
 the pairwise consistency test fails, which puts the module in its error
 state. On a failure nothing is written, except that a refused second
 copy zeroes the public key already copied.

 # Safety

 Each non-NULL pointer must be valid: `xi_ptr` for reads of 48 bytes,
 `pk_out` for writes of 32 bytes and `sk_out` for writes of 64 bytes.
 */
int oxi_slh_dsa_shake_128s_keygen(const uint8_t *xi_ptr, uint8_t *pk_out, uint8_t *sk_out);

/*
 Sign a message with SLH-DSA-SHAKE-128s (FIPS 205 §10.2.1 Algorithm 22,
 external `slh_sign`).

 Reads exactly 64 bytes from `sk_ptr`, `msg_len` bytes from `msg_ptr`,
 and `ctx_len` bytes from `ctx_ptr`. Writes the 7 856-byte signature into
 `sig_out`. Pass `ctx_len = 0` (with any `ctx_ptr`) for the empty context.

 Signing is the deterministic variant (opt_rand = PK.seed in FIPS 205
 Algorithm 19, `slh_sign_internal`): the same `(sk, msg, ctx)` gives the
 same signature on every call.

 Returns `Ok = 0` on success, otherwise:
 - `NullPointer = 10`: `sk_ptr` or `sig_out` is NULL, or `msg_ptr` or
   `ctx_ptr` is NULL with a non-zero length.
 - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`, or
   `ctx_len` exceeds 255 (FIPS 205 §10.2.1).
 - `NotOperational = 1`: the module is not operational, or leaves the
   operational state before the signature is copied out.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   SLH-DSA-SHAKE-128s signing.

 The signature is written only on success.

 # Safety

 Each non-NULL pointer must be valid: `sk_ptr` for reads of 64 bytes,
 `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes, and `sig_out`
 for writes of 7 856 bytes.
 */
int oxi_slh_dsa_shake_128s_sign(const uint8_t *sk_ptr,
                                const uint8_t *msg_ptr,
                                uintptr_t msg_len,
                                const uint8_t *ctx_ptr,
                                uintptr_t ctx_len,
                                uint8_t *sig_out);

/*
 Verify an SLH-DSA-SHAKE-128s signature (FIPS 205 §10.3 Algorithm 24,
 external `slh_verify`).

 Reads exactly 32 bytes from `pk_ptr`, `msg_len` bytes from `msg_ptr`,
 `ctx_len` bytes from `ctx_ptr`, and 7 856 bytes from `sig_ptr`. Pass
 `ctx_len = 0` for the empty context.

 Returns `Ok = 0` for a valid signature, otherwise:
 - `NullPointer = 10`: `pk_ptr` or `sig_ptr` is NULL, or `msg_ptr` or
   `ctx_ptr` is NULL with a non-zero length.
 - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   SLH-DSA-SHAKE-128s verification.
 - `TagMismatch = 22`: the signature does not verify, or `ctx_len`
   exceeds 255 (FIPS 205 §10.3).

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 32 bytes,
 `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes and `sig_ptr`
 of 7 856 bytes.
 */
int oxi_slh_dsa_shake_128s_verify(const uint8_t *pk_ptr,
                                  const uint8_t *msg_ptr,
                                  uintptr_t msg_len,
                                  const uint8_t *ctx_ptr,
                                  uintptr_t ctx_len,
                                  const uint8_t *sig_ptr);

/*
 Generate an SLH-DSA-SHAKE-128f key pair from a 48-byte caller-supplied
 seed `SK.seed ‖ SK.prf ‖ PK.seed` (FIPS 205 §9.1 Algorithm 18; n=16,
 fast variant), and run the pairwise consistency test on it (FIPS 140-3
 IG 10.3.A) before anything is written.

 Deprecated: use [`oxi_slh_dsa_shake_128f_keygen_rbg`], which draws the
 seeds inside the module (FIPS 205 §10.1 Algorithm 21). FIPS 205 §9
 requires the module to generate the seeds, so this function is not the
 approved key generation service. It is removed at ABI 5, the next ABI
 number.

 Buffers: `xi_ptr`, 48 bytes; `pk_out`, 32 writable bytes; `sk_out`, 64
 writable bytes.

 Returns `Ok = 0` on success, `NullPointer = 10` for a NULL pointer,
 `NotOperational = 1` when the module is not operational,
 `AlgorithmRestricted = 6` when the active profile does not admit
 SLH-DSA-SHAKE-128f key generation, and `ConditionalTestFailed = 3` when
 the pairwise consistency test fails, which puts the module in its error
 state. On a failure nothing is written, except that a refused second
 copy zeroes the public key already copied.

 # Safety

 Each non-NULL pointer must be valid: `xi_ptr` for reads of 48 bytes,
 `pk_out` for writes of 32 bytes and `sk_out` for writes of 64 bytes.
 */
int oxi_slh_dsa_shake_128f_keygen(const uint8_t *xi_ptr, uint8_t *pk_out, uint8_t *sk_out);

/*
 Sign a message with SLH-DSA-SHAKE-128f (FIPS 205 §10.2.1 Algorithm 22,
 external `slh_sign`).

 Reads exactly 64 bytes from `sk_ptr`, `msg_len` bytes from `msg_ptr`,
 and `ctx_len` bytes from `ctx_ptr`. Writes the 17 088-byte signature
 into `sig_out`. Pass `ctx_len = 0` (with any `ctx_ptr`) for the empty
 context.

 Signing is the deterministic variant (opt_rand = PK.seed in FIPS 205
 Algorithm 19, `slh_sign_internal`): the same `(sk, msg, ctx)` gives the
 same signature on every call.

 Returns `Ok = 0` on success, otherwise:
 - `NullPointer = 10`: `sk_ptr` or `sig_out` is NULL, or `msg_ptr` or
   `ctx_ptr` is NULL with a non-zero length.
 - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`, or
   `ctx_len` exceeds 255 (FIPS 205 §10.2.1).
 - `NotOperational = 1`: the module is not operational, or leaves the
   operational state before the signature is copied out.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   SLH-DSA-SHAKE-128f signing.

 The signature is written only on success.

 # Safety

 Each non-NULL pointer must be valid: `sk_ptr` for reads of 64 bytes,
 `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes, and `sig_out`
 for writes of 17 088 bytes.
 */
int oxi_slh_dsa_shake_128f_sign(const uint8_t *sk_ptr,
                                const uint8_t *msg_ptr,
                                uintptr_t msg_len,
                                const uint8_t *ctx_ptr,
                                uintptr_t ctx_len,
                                uint8_t *sig_out);

/*
 Verify an SLH-DSA-SHAKE-128f signature (FIPS 205 §10.3 Algorithm 24,
 external `slh_verify`).

 Reads exactly 32 bytes from `pk_ptr`, `msg_len` bytes from `msg_ptr`,
 `ctx_len` bytes from `ctx_ptr`, and 17 088 bytes from `sig_ptr`. Pass
 `ctx_len = 0` for the empty context.

 Returns `Ok = 0` for a valid signature, otherwise:
 - `NullPointer = 10`: `pk_ptr` or `sig_ptr` is NULL, or `msg_ptr` or
   `ctx_ptr` is NULL with a non-zero length.
 - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   SLH-DSA-SHAKE-128f verification.
 - `TagMismatch = 22`: the signature does not verify, or `ctx_len`
   exceeds 255 (FIPS 205 §10.3).

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 32 bytes,
 `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes and `sig_ptr`
 of 17 088 bytes.
 */
int oxi_slh_dsa_shake_128f_verify(const uint8_t *pk_ptr,
                                  const uint8_t *msg_ptr,
                                  uintptr_t msg_len,
                                  const uint8_t *ctx_ptr,
                                  uintptr_t ctx_len,
                                  const uint8_t *sig_ptr);

/*
 Generate an SLH-DSA-SHAKE-192s key pair from a 72-byte caller-supplied
 seed `SK.seed ‖ SK.prf ‖ PK.seed` (FIPS 205 §9.1 Algorithm 18; n=24),
 and run the pairwise consistency test on it (FIPS 140-3 IG 10.3.A)
 before anything is written.

 Deprecated: use [`oxi_slh_dsa_shake_192s_keygen_rbg`], which draws the
 seeds inside the module (FIPS 205 §10.1 Algorithm 21). FIPS 205 §9
 requires the module to generate the seeds, so this function is not the
 approved key generation service. It is removed at ABI 5, the next ABI
 number.

 Buffers: `xi_ptr`, 72 bytes; `pk_out`, 48 writable bytes; `sk_out`, 96
 writable bytes.

 Returns `Ok = 0` on success, `NullPointer = 10` for a NULL pointer,
 `NotOperational = 1` when the module is not operational,
 `AlgorithmRestricted = 6` when the active profile does not admit
 SLH-DSA-SHAKE-192s key generation, and `ConditionalTestFailed = 3` when
 the pairwise consistency test fails, which puts the module in its error
 state. On a failure nothing is written, except that a refused second
 copy zeroes the public key already copied.

 # Safety

 Each non-NULL pointer must be valid: `xi_ptr` for reads of 72 bytes,
 `pk_out` for writes of 48 bytes and `sk_out` for writes of 96 bytes.
 */
int oxi_slh_dsa_shake_192s_keygen(const uint8_t *xi_ptr, uint8_t *pk_out, uint8_t *sk_out);

/*
 Sign a message with SLH-DSA-SHAKE-192s (FIPS 205 §10.2.1 Algorithm 22,
 external `slh_sign`).

 Reads exactly 96 bytes from `sk_ptr`, `msg_len` bytes from `msg_ptr`,
 and `ctx_len` bytes from `ctx_ptr`. Writes the 16 224-byte signature
 into `sig_out`. Pass `ctx_len = 0` (with any `ctx_ptr`) for the empty
 context.

 Signing is the deterministic variant (opt_rand = PK.seed in FIPS 205
 Algorithm 19, `slh_sign_internal`): the same `(sk, msg, ctx)` gives the
 same signature on every call.

 Returns `Ok = 0` on success, otherwise:
 - `NullPointer = 10`: `sk_ptr` or `sig_out` is NULL, or `msg_ptr` or
   `ctx_ptr` is NULL with a non-zero length.
 - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`, or
   `ctx_len` exceeds 255 (FIPS 205 §10.2.1).
 - `NotOperational = 1`: the module is not operational, or leaves the
   operational state before the signature is copied out.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   SLH-DSA-SHAKE-192s signing.

 The signature is written only on success.

 # Safety

 Each non-NULL pointer must be valid: `sk_ptr` for reads of 96 bytes,
 `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes, and `sig_out`
 for writes of 16 224 bytes.
 */
int oxi_slh_dsa_shake_192s_sign(const uint8_t *sk_ptr,
                                const uint8_t *msg_ptr,
                                uintptr_t msg_len,
                                const uint8_t *ctx_ptr,
                                uintptr_t ctx_len,
                                uint8_t *sig_out);

/*
 Verify an SLH-DSA-SHAKE-192s signature (FIPS 205 §10.3 Algorithm 24,
 external `slh_verify`).

 Reads exactly 48 bytes from `pk_ptr`, `msg_len` bytes from `msg_ptr`,
 `ctx_len` bytes from `ctx_ptr`, and 16 224 bytes from `sig_ptr`. Pass
 `ctx_len = 0` for the empty context.

 Returns `Ok = 0` for a valid signature, otherwise:
 - `NullPointer = 10`: `pk_ptr` or `sig_ptr` is NULL, or `msg_ptr` or
   `ctx_ptr` is NULL with a non-zero length.
 - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   SLH-DSA-SHAKE-192s verification.
 - `TagMismatch = 22`: the signature does not verify, or `ctx_len`
   exceeds 255 (FIPS 205 §10.3).

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
 `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes and `sig_ptr`
 of 16 224 bytes.
 */
int oxi_slh_dsa_shake_192s_verify(const uint8_t *pk_ptr,
                                  const uint8_t *msg_ptr,
                                  uintptr_t msg_len,
                                  const uint8_t *ctx_ptr,
                                  uintptr_t ctx_len,
                                  const uint8_t *sig_ptr);

/*
 Generate an SLH-DSA-SHAKE-192f key pair from a 72-byte caller-supplied
 seed `SK.seed ‖ SK.prf ‖ PK.seed` (FIPS 205 §9.1 Algorithm 18; n=24,
 fast variant), and run the pairwise consistency test on it (FIPS 140-3
 IG 10.3.A) before anything is written.

 Deprecated: use [`oxi_slh_dsa_shake_192f_keygen_rbg`], which draws the
 seeds inside the module (FIPS 205 §10.1 Algorithm 21). FIPS 205 §9
 requires the module to generate the seeds, so this function is not the
 approved key generation service. It is removed at ABI 5, the next ABI
 number.

 Buffers: `xi_ptr`, 72 bytes; `pk_out`, 48 writable bytes; `sk_out`, 96
 writable bytes.

 Returns `Ok = 0` on success, `NullPointer = 10` for a NULL pointer,
 `NotOperational = 1` when the module is not operational,
 `AlgorithmRestricted = 6` when the active profile does not admit
 SLH-DSA-SHAKE-192f key generation, and `ConditionalTestFailed = 3` when
 the pairwise consistency test fails, which puts the module in its error
 state. On a failure nothing is written, except that a refused second
 copy zeroes the public key already copied.

 # Safety

 Each non-NULL pointer must be valid: `xi_ptr` for reads of 72 bytes,
 `pk_out` for writes of 48 bytes and `sk_out` for writes of 96 bytes.
 */
int oxi_slh_dsa_shake_192f_keygen(const uint8_t *xi_ptr, uint8_t *pk_out, uint8_t *sk_out);

/*
 Sign a message with SLH-DSA-SHAKE-192f (FIPS 205 §10.2.1 Algorithm 22,
 external `slh_sign`).

 Reads exactly 96 bytes from `sk_ptr`, `msg_len` bytes from `msg_ptr`,
 and `ctx_len` bytes from `ctx_ptr`. Writes the 35 664-byte signature
 into `sig_out`. Pass `ctx_len = 0` (with any `ctx_ptr`) for the empty
 context.

 Signing is the deterministic variant (opt_rand = PK.seed in FIPS 205
 Algorithm 19, `slh_sign_internal`): the same `(sk, msg, ctx)` gives the
 same signature on every call.

 Returns `Ok = 0` on success, otherwise:
 - `NullPointer = 10`: `sk_ptr` or `sig_out` is NULL, or `msg_ptr` or
   `ctx_ptr` is NULL with a non-zero length.
 - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`, or
   `ctx_len` exceeds 255 (FIPS 205 §10.2.1).
 - `NotOperational = 1`: the module is not operational, or leaves the
   operational state before the signature is copied out.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   SLH-DSA-SHAKE-192f signing.

 The signature is written only on success.

 # Safety

 Each non-NULL pointer must be valid: `sk_ptr` for reads of 96 bytes,
 `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes, and `sig_out`
 for writes of 35 664 bytes.
 */
int oxi_slh_dsa_shake_192f_sign(const uint8_t *sk_ptr,
                                const uint8_t *msg_ptr,
                                uintptr_t msg_len,
                                const uint8_t *ctx_ptr,
                                uintptr_t ctx_len,
                                uint8_t *sig_out);

/*
 Verify an SLH-DSA-SHAKE-192f signature (FIPS 205 §10.3 Algorithm 24,
 external `slh_verify`).

 Reads exactly 48 bytes from `pk_ptr`, `msg_len` bytes from `msg_ptr`,
 `ctx_len` bytes from `ctx_ptr`, and 35 664 bytes from `sig_ptr`. Pass
 `ctx_len = 0` for the empty context.

 Returns `Ok = 0` for a valid signature, otherwise:
 - `NullPointer = 10`: `pk_ptr` or `sig_ptr` is NULL, or `msg_ptr` or
   `ctx_ptr` is NULL with a non-zero length.
 - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   SLH-DSA-SHAKE-192f verification.
 - `TagMismatch = 22`: the signature does not verify, or `ctx_len`
   exceeds 255 (FIPS 205 §10.3).

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
 `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes and `sig_ptr`
 of 35 664 bytes.
 */
int oxi_slh_dsa_shake_192f_verify(const uint8_t *pk_ptr,
                                  const uint8_t *msg_ptr,
                                  uintptr_t msg_len,
                                  const uint8_t *ctx_ptr,
                                  uintptr_t ctx_len,
                                  const uint8_t *sig_ptr);

/*
 Generate an SLH-DSA-SHAKE-256s key pair from a 96-byte caller-supplied
 seed `SK.seed ‖ SK.prf ‖ PK.seed` (FIPS 205 §9.1 Algorithm 18; n=32),
 and run the pairwise consistency test on it (FIPS 140-3 IG 10.3.A)
 before anything is written.

 Deprecated: use [`oxi_slh_dsa_shake_256s_keygen_rbg`], which draws the
 seeds inside the module (FIPS 205 §10.1 Algorithm 21). FIPS 205 §9
 requires the module to generate the seeds, so this function is not the
 approved key generation service. It is removed at ABI 5, the next ABI
 number.

 Buffers: `xi_ptr`, 96 bytes; `pk_out`, 64 writable bytes; `sk_out`, 128
 writable bytes.

 Returns `Ok = 0` on success, `NullPointer = 10` for a NULL pointer,
 `NotOperational = 1` when the module is not operational,
 `AlgorithmRestricted = 6` when the active profile does not admit
 SLH-DSA-SHAKE-256s key generation, and `ConditionalTestFailed = 3` when
 the pairwise consistency test fails, which puts the module in its error
 state. On a failure nothing is written, except that a refused second
 copy zeroes the public key already copied.

 # Safety

 Each non-NULL pointer must be valid: `xi_ptr` for reads of 96 bytes,
 `pk_out` for writes of 64 bytes and `sk_out` for writes of 128 bytes.
 */
int oxi_slh_dsa_shake_256s_keygen(const uint8_t *xi_ptr, uint8_t *pk_out, uint8_t *sk_out);

/*
 Sign a message with SLH-DSA-SHAKE-256s (FIPS 205 §10.2.1 Algorithm 22,
 external `slh_sign`).

 Reads exactly 128 bytes from `sk_ptr`, `msg_len` bytes from `msg_ptr`,
 and `ctx_len` bytes from `ctx_ptr`. Writes the 29 792-byte signature
 into `sig_out`. Pass `ctx_len = 0` (with any `ctx_ptr`) for the empty
 context.

 Signing is the deterministic variant (opt_rand = PK.seed in FIPS 205
 Algorithm 19, `slh_sign_internal`): the same `(sk, msg, ctx)` gives the
 same signature on every call.

 Returns `Ok = 0` on success, otherwise:
 - `NullPointer = 10`: `sk_ptr` or `sig_out` is NULL, or `msg_ptr` or
   `ctx_ptr` is NULL with a non-zero length.
 - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`, or
   `ctx_len` exceeds 255 (FIPS 205 §10.2.1).
 - `NotOperational = 1`: the module is not operational, or leaves the
   operational state before the signature is copied out.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   SLH-DSA-SHAKE-256s signing.

 The signature is written only on success.

 # Safety

 Each non-NULL pointer must be valid: `sk_ptr` for reads of 128 bytes,
 `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes, and `sig_out`
 for writes of 29 792 bytes.
 */
int oxi_slh_dsa_shake_256s_sign(const uint8_t *sk_ptr,
                                const uint8_t *msg_ptr,
                                uintptr_t msg_len,
                                const uint8_t *ctx_ptr,
                                uintptr_t ctx_len,
                                uint8_t *sig_out);

/*
 Verify an SLH-DSA-SHAKE-256s signature (FIPS 205 §10.3 Algorithm 24,
 external `slh_verify`).

 Reads exactly 64 bytes from `pk_ptr`, `msg_len` bytes from `msg_ptr`,
 `ctx_len` bytes from `ctx_ptr`, and 29 792 bytes from `sig_ptr`. Pass
 `ctx_len = 0` for the empty context.

 Returns `Ok = 0` for a valid signature, otherwise:
 - `NullPointer = 10`: `pk_ptr` or `sig_ptr` is NULL, or `msg_ptr` or
   `ctx_ptr` is NULL with a non-zero length.
 - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   SLH-DSA-SHAKE-256s verification.
 - `TagMismatch = 22`: the signature does not verify, or `ctx_len`
   exceeds 255 (FIPS 205 §10.3).

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 64 bytes,
 `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes and `sig_ptr`
 of 29 792 bytes.
 */
int oxi_slh_dsa_shake_256s_verify(const uint8_t *pk_ptr,
                                  const uint8_t *msg_ptr,
                                  uintptr_t msg_len,
                                  const uint8_t *ctx_ptr,
                                  uintptr_t ctx_len,
                                  const uint8_t *sig_ptr);

/*
 Generate an SLH-DSA-SHAKE-256f key pair from a 96-byte caller-supplied
 seed `SK.seed ‖ SK.prf ‖ PK.seed` (FIPS 205 §9.1 Algorithm 18; n=32,
 fast variant), and run the pairwise consistency test on it (FIPS 140-3
 IG 10.3.A) before anything is written.

 Deprecated: use [`oxi_slh_dsa_shake_256f_keygen_rbg`], which draws the
 seeds inside the module (FIPS 205 §10.1 Algorithm 21). FIPS 205 §9
 requires the module to generate the seeds, so this function is not the
 approved key generation service. It is removed at ABI 5, the next ABI
 number.

 Buffers: `xi_ptr`, 96 bytes; `pk_out`, 64 writable bytes; `sk_out`, 128
 writable bytes.

 Returns `Ok = 0` on success, `NullPointer = 10` for a NULL pointer,
 `NotOperational = 1` when the module is not operational,
 `AlgorithmRestricted = 6` when the active profile does not admit
 SLH-DSA-SHAKE-256f key generation, and `ConditionalTestFailed = 3` when
 the pairwise consistency test fails, which puts the module in its error
 state. On a failure nothing is written, except that a refused second
 copy zeroes the public key already copied.

 # Safety

 Each non-NULL pointer must be valid: `xi_ptr` for reads of 96 bytes,
 `pk_out` for writes of 64 bytes and `sk_out` for writes of 128 bytes.
 */
int oxi_slh_dsa_shake_256f_keygen(const uint8_t *xi_ptr, uint8_t *pk_out, uint8_t *sk_out);

/*
 Sign a message with SLH-DSA-SHAKE-256f (FIPS 205 §10.2.1 Algorithm 22,
 external `slh_sign`).

 Reads exactly 128 bytes from `sk_ptr`, `msg_len` bytes from `msg_ptr`,
 and `ctx_len` bytes from `ctx_ptr`. Writes the 49 856-byte signature
 into `sig_out`. Pass `ctx_len = 0` (with any `ctx_ptr`) for the empty
 context.

 Signing is the deterministic variant (opt_rand = PK.seed in FIPS 205
 Algorithm 19, `slh_sign_internal`): the same `(sk, msg, ctx)` gives the
 same signature on every call.

 Returns `Ok = 0` on success, otherwise:
 - `NullPointer = 10`: `sk_ptr` or `sig_out` is NULL, or `msg_ptr` or
   `ctx_ptr` is NULL with a non-zero length.
 - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`, or
   `ctx_len` exceeds 255 (FIPS 205 §10.2.1).
 - `NotOperational = 1`: the module is not operational, or leaves the
   operational state before the signature is copied out.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   SLH-DSA-SHAKE-256f signing.

 The signature is written only on success.

 # Safety

 Each non-NULL pointer must be valid: `sk_ptr` for reads of 128 bytes,
 `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes, and `sig_out`
 for writes of 49 856 bytes.
 */
int oxi_slh_dsa_shake_256f_sign(const uint8_t *sk_ptr,
                                const uint8_t *msg_ptr,
                                uintptr_t msg_len,
                                const uint8_t *ctx_ptr,
                                uintptr_t ctx_len,
                                uint8_t *sig_out);

/*
 Verify an SLH-DSA-SHAKE-256f signature (FIPS 205 §10.3 Algorithm 24,
 external `slh_verify`).

 Reads exactly 64 bytes from `pk_ptr`, `msg_len` bytes from `msg_ptr`,
 `ctx_len` bytes from `ctx_ptr`, and 49 856 bytes from `sig_ptr`. Pass
 `ctx_len = 0` for the empty context.

 Returns `Ok = 0` for a valid signature, otherwise:
 - `NullPointer = 10`: `pk_ptr` or `sig_ptr` is NULL, or `msg_ptr` or
   `ctx_ptr` is NULL with a non-zero length.
 - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit
   SLH-DSA-SHAKE-256f verification.
 - `TagMismatch = 22`: the signature does not verify, or `ctx_len`
   exceeds 255 (FIPS 205 §10.3).

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 64 bytes,
 `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes and `sig_ptr`
 of 49 856 bytes.
 */
int oxi_slh_dsa_shake_256f_verify(const uint8_t *pk_ptr,
                                  const uint8_t *msg_ptr,
                                  uintptr_t msg_len,
                                  const uint8_t *ctx_ptr,
                                  uintptr_t ctx_len,
                                  const uint8_t *sig_ptr);

/*
 Verify an LMS signature under LMS_SHA256_M32_H10 / LMOTS_SHA256_N32_W4
 (SP 800-208 §4.1). [`oxi_lms_verify_any`] takes any of the 80 pairs.

 Reads the 56-byte public key from `pk_ptr`, `msg_len` bytes from
 `msg_ptr`, and the 2508-byte signature from `sig_ptr`.

 Returns `OxiResult::Ok = 0` for a valid signature,
 `OxiResult::TagMismatch = 22` for any verification failure
 (a malformed key or signature included), `NullPointer = 10` if `pk_ptr`
 or `sig_ptr` is NULL or `msg_ptr` is NULL with a non-zero `msg_len`,
 `InvalidInput = 5` if `msg_len` exceeds `PTRDIFF_MAX`,
 `NotOperational = 1` when the module is not operational, or
 `AlgorithmRestricted = 6` when the active profile does not admit the set.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 2508 bytes.
 */
int oxi_lms_verify(const uint8_t *pk_ptr,
                   const uint8_t *msg_ptr,
                   uintptr_t msg_len,
                   const uint8_t *sig_ptr);

/*
 Verify an LMS signature under whichever of the 80 SP 800-208
 §4.1–§4.4 parameter pairs its public key names.

 Reads the LMS and LM-OTS typecodes from the first 8 bytes of the
 `pk_len`-byte public key and verifies under the pair they name.

 Returns `OxiResult::Ok = 0` for a valid signature,
 `OxiResult::InvalidInput = 5` when the input names no pair (fewer than
 8 public-key bytes, a typecode pair outside the 80, or a `pk_len` or
 `sig_len` that is not the named pair's), `OxiResult::TagMismatch = 22`
 when the named pair's verifier rejects the signature,
 `NullPointer = 10` if a pointer is NULL with a non-zero length,
 `InvalidInput = 5` also if a length exceeds `PTRDIFF_MAX`,
 `NotOperational = 1` when the module is not operational, or
 `AlgorithmRestricted = 6` when the active profile does not admit the
 named pair.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of `pk_len`
 bytes, `msg_ptr` of `msg_len` bytes and `sig_ptr` of `sig_len` bytes.
 */
int oxi_lms_verify_any(const uint8_t *pk_ptr,
                       uintptr_t pk_len,
                       const uint8_t *msg_ptr,
                       uintptr_t msg_len,
                       const uint8_t *sig_ptr,
                       uintptr_t sig_len);

/*
 Verify an LMS signature for the SHA-256 M=32 H=5 W=1 variant.

 Reads 56-byte pk, `msg_len`-byte message, and
 8684-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.1.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 8684 bytes.
 */
int oxi_lms_sha256_m32_h5_w1_verify(const uint8_t *pk_ptr,
                                    const uint8_t *msg_ptr,
                                    uintptr_t msg_len,
                                    const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHA-256 M=32 H=5 W=2 variant.

 Reads 56-byte pk, `msg_len`-byte message, and
 4460-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.1.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 4460 bytes.
 */
int oxi_lms_sha256_m32_h5_w2_verify(const uint8_t *pk_ptr,
                                    const uint8_t *msg_ptr,
                                    uintptr_t msg_len,
                                    const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHA-256 M=32 H=5 W=4 variant.

 Reads 56-byte pk, `msg_len`-byte message, and
 2348-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.1.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 2348 bytes.
 */
int oxi_lms_sha256_m32_h5_w4_verify(const uint8_t *pk_ptr,
                                    const uint8_t *msg_ptr,
                                    uintptr_t msg_len,
                                    const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHA-256 M=32 H=5 W=8 variant.

 Reads 56-byte pk, `msg_len`-byte message, and
 1292-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.1.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1292 bytes.
 */
int oxi_lms_sha256_m32_h5_w8_verify(const uint8_t *pk_ptr,
                                    const uint8_t *msg_ptr,
                                    uintptr_t msg_len,
                                    const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHA-256 M=32 H=10 W=1 variant.

 Reads 56-byte pk, `msg_len`-byte message, and
 8844-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.1.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 8844 bytes.
 */
int oxi_lms_sha256_m32_h10_w1_verify(const uint8_t *pk_ptr,
                                     const uint8_t *msg_ptr,
                                     uintptr_t msg_len,
                                     const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHA-256 M=32 H=10 W=2 variant.

 Reads 56-byte pk, `msg_len`-byte message, and
 4620-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.1.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 4620 bytes.
 */
int oxi_lms_sha256_m32_h10_w2_verify(const uint8_t *pk_ptr,
                                     const uint8_t *msg_ptr,
                                     uintptr_t msg_len,
                                     const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHA-256 M=32 H=10 W=4 variant.

 Reads 56-byte pk, `msg_len`-byte message, and
 2508-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.1.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 2508 bytes.
 */
int oxi_lms_sha256_m32_h10_w4_verify(const uint8_t *pk_ptr,
                                     const uint8_t *msg_ptr,
                                     uintptr_t msg_len,
                                     const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHA-256 M=32 H=10 W=8 variant.

 Reads 56-byte pk, `msg_len`-byte message, and
 1452-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.1.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1452 bytes.
 */
int oxi_lms_sha256_m32_h10_w8_verify(const uint8_t *pk_ptr,
                                     const uint8_t *msg_ptr,
                                     uintptr_t msg_len,
                                     const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHA-256 M=32 H=15 W=1 variant.

 Reads 56-byte pk, `msg_len`-byte message, and
 9004-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.1.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 9004 bytes.
 */
int oxi_lms_sha256_m32_h15_w1_verify(const uint8_t *pk_ptr,
                                     const uint8_t *msg_ptr,
                                     uintptr_t msg_len,
                                     const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHA-256 M=32 H=15 W=2 variant.

 Reads 56-byte pk, `msg_len`-byte message, and
 4780-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.1.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 4780 bytes.
 */
int oxi_lms_sha256_m32_h15_w2_verify(const uint8_t *pk_ptr,
                                     const uint8_t *msg_ptr,
                                     uintptr_t msg_len,
                                     const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHA-256 M=32 H=15 W=4 variant.

 Reads 56-byte pk, `msg_len`-byte message, and
 2668-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.1.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 2668 bytes.
 */
int oxi_lms_sha256_m32_h15_w4_verify(const uint8_t *pk_ptr,
                                     const uint8_t *msg_ptr,
                                     uintptr_t msg_len,
                                     const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHA-256 M=32 H=15 W=8 variant.

 Reads 56-byte pk, `msg_len`-byte message, and
 1612-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.1.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1612 bytes.
 */
int oxi_lms_sha256_m32_h15_w8_verify(const uint8_t *pk_ptr,
                                     const uint8_t *msg_ptr,
                                     uintptr_t msg_len,
                                     const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHA-256 M=32 H=20 W=1 variant.

 Reads 56-byte pk, `msg_len`-byte message, and
 9164-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.1.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 9164 bytes.
 */
int oxi_lms_sha256_m32_h20_w1_verify(const uint8_t *pk_ptr,
                                     const uint8_t *msg_ptr,
                                     uintptr_t msg_len,
                                     const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHA-256 M=32 H=20 W=2 variant.

 Reads 56-byte pk, `msg_len`-byte message, and
 4940-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.1.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 4940 bytes.
 */
int oxi_lms_sha256_m32_h20_w2_verify(const uint8_t *pk_ptr,
                                     const uint8_t *msg_ptr,
                                     uintptr_t msg_len,
                                     const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHA-256 M=32 H=20 W=4 variant.

 Reads 56-byte pk, `msg_len`-byte message, and
 2828-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.1.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 2828 bytes.
 */
int oxi_lms_sha256_m32_h20_w4_verify(const uint8_t *pk_ptr,
                                     const uint8_t *msg_ptr,
                                     uintptr_t msg_len,
                                     const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHA-256 M=32 H=20 W=8 variant.

 Reads 56-byte pk, `msg_len`-byte message, and
 1772-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.1.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1772 bytes.
 */
int oxi_lms_sha256_m32_h20_w8_verify(const uint8_t *pk_ptr,
                                     const uint8_t *msg_ptr,
                                     uintptr_t msg_len,
                                     const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHA-256 M=32 H=25 W=1 variant.

 Reads 56-byte pk, `msg_len`-byte message, and
 9324-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.1.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 9324 bytes.
 */
int oxi_lms_sha256_m32_h25_w1_verify(const uint8_t *pk_ptr,
                                     const uint8_t *msg_ptr,
                                     uintptr_t msg_len,
                                     const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHA-256 M=32 H=25 W=2 variant.

 Reads 56-byte pk, `msg_len`-byte message, and
 5100-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.1.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 5100 bytes.
 */
int oxi_lms_sha256_m32_h25_w2_verify(const uint8_t *pk_ptr,
                                     const uint8_t *msg_ptr,
                                     uintptr_t msg_len,
                                     const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHA-256 M=32 H=25 W=4 variant.

 Reads 56-byte pk, `msg_len`-byte message, and
 2988-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.1.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 2988 bytes.
 */
int oxi_lms_sha256_m32_h25_w4_verify(const uint8_t *pk_ptr,
                                     const uint8_t *msg_ptr,
                                     uintptr_t msg_len,
                                     const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHA-256 M=32 H=25 W=8 variant.

 Reads 56-byte pk, `msg_len`-byte message, and
 1932-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.1.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1932 bytes.
 */
int oxi_lms_sha256_m32_h25_w8_verify(const uint8_t *pk_ptr,
                                     const uint8_t *msg_ptr,
                                     uintptr_t msg_len,
                                     const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHA-256 M=24 H=5 W=1 variant.

 Reads 48-byte pk, `msg_len`-byte message, and
 4956-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.2.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 4956 bytes.
 */
int oxi_lms_sha256_m24_h5_w1_verify(const uint8_t *pk_ptr,
                                    const uint8_t *msg_ptr,
                                    uintptr_t msg_len,
                                    const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHA-256 M=24 H=5 W=2 variant.

 Reads 48-byte pk, `msg_len`-byte message, and
 2580-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.2.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 2580 bytes.
 */
int oxi_lms_sha256_m24_h5_w2_verify(const uint8_t *pk_ptr,
                                    const uint8_t *msg_ptr,
                                    uintptr_t msg_len,
                                    const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHA-256 M=24 H=5 W=4 variant.

 Reads 48-byte pk, `msg_len`-byte message, and
 1380-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.2.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1380 bytes.
 */
int oxi_lms_sha256_m24_h5_w4_verify(const uint8_t *pk_ptr,
                                    const uint8_t *msg_ptr,
                                    uintptr_t msg_len,
                                    const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHA-256 M=24 H=5 W=8 variant.

 Reads 48-byte pk, `msg_len`-byte message, and
 780-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.2.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 780 bytes.
 */
int oxi_lms_sha256_m24_h5_w8_verify(const uint8_t *pk_ptr,
                                    const uint8_t *msg_ptr,
                                    uintptr_t msg_len,
                                    const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHA-256 M=24 H=10 W=1 variant.

 Reads 48-byte pk, `msg_len`-byte message, and
 5076-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.2.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 5076 bytes.
 */
int oxi_lms_sha256_m24_h10_w1_verify(const uint8_t *pk_ptr,
                                     const uint8_t *msg_ptr,
                                     uintptr_t msg_len,
                                     const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHA-256 M=24 H=10 W=2 variant.

 Reads 48-byte pk, `msg_len`-byte message, and
 2700-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.2.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 2700 bytes.
 */
int oxi_lms_sha256_m24_h10_w2_verify(const uint8_t *pk_ptr,
                                     const uint8_t *msg_ptr,
                                     uintptr_t msg_len,
                                     const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHA-256 M=24 H=10 W=4 variant.

 Reads 48-byte pk, `msg_len`-byte message, and
 1500-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.2.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1500 bytes.
 */
int oxi_lms_sha256_m24_h10_w4_verify(const uint8_t *pk_ptr,
                                     const uint8_t *msg_ptr,
                                     uintptr_t msg_len,
                                     const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHA-256 M=24 H=10 W=8 variant.

 Reads 48-byte pk, `msg_len`-byte message, and
 900-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.2.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 900 bytes.
 */
int oxi_lms_sha256_m24_h10_w8_verify(const uint8_t *pk_ptr,
                                     const uint8_t *msg_ptr,
                                     uintptr_t msg_len,
                                     const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHA-256 M=24 H=15 W=1 variant.

 Reads 48-byte pk, `msg_len`-byte message, and
 5196-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.2.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 5196 bytes.
 */
int oxi_lms_sha256_m24_h15_w1_verify(const uint8_t *pk_ptr,
                                     const uint8_t *msg_ptr,
                                     uintptr_t msg_len,
                                     const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHA-256 M=24 H=15 W=2 variant.

 Reads 48-byte pk, `msg_len`-byte message, and
 2820-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.2.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 2820 bytes.
 */
int oxi_lms_sha256_m24_h15_w2_verify(const uint8_t *pk_ptr,
                                     const uint8_t *msg_ptr,
                                     uintptr_t msg_len,
                                     const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHA-256 M=24 H=15 W=4 variant.

 Reads 48-byte pk, `msg_len`-byte message, and
 1620-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.2.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1620 bytes.
 */
int oxi_lms_sha256_m24_h15_w4_verify(const uint8_t *pk_ptr,
                                     const uint8_t *msg_ptr,
                                     uintptr_t msg_len,
                                     const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHA-256 M=24 H=15 W=8 variant.

 Reads 48-byte pk, `msg_len`-byte message, and
 1020-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.2.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1020 bytes.
 */
int oxi_lms_sha256_m24_h15_w8_verify(const uint8_t *pk_ptr,
                                     const uint8_t *msg_ptr,
                                     uintptr_t msg_len,
                                     const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHA-256 M=24 H=20 W=1 variant.

 Reads 48-byte pk, `msg_len`-byte message, and
 5316-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.2.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 5316 bytes.
 */
int oxi_lms_sha256_m24_h20_w1_verify(const uint8_t *pk_ptr,
                                     const uint8_t *msg_ptr,
                                     uintptr_t msg_len,
                                     const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHA-256 M=24 H=20 W=2 variant.

 Reads 48-byte pk, `msg_len`-byte message, and
 2940-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.2.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 2940 bytes.
 */
int oxi_lms_sha256_m24_h20_w2_verify(const uint8_t *pk_ptr,
                                     const uint8_t *msg_ptr,
                                     uintptr_t msg_len,
                                     const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHA-256 M=24 H=20 W=4 variant.

 Reads 48-byte pk, `msg_len`-byte message, and
 1740-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.2.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1740 bytes.
 */
int oxi_lms_sha256_m24_h20_w4_verify(const uint8_t *pk_ptr,
                                     const uint8_t *msg_ptr,
                                     uintptr_t msg_len,
                                     const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHA-256 M=24 H=20 W=8 variant.

 Reads 48-byte pk, `msg_len`-byte message, and
 1140-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.2.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1140 bytes.
 */
int oxi_lms_sha256_m24_h20_w8_verify(const uint8_t *pk_ptr,
                                     const uint8_t *msg_ptr,
                                     uintptr_t msg_len,
                                     const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHA-256 M=24 H=25 W=1 variant.

 Reads 48-byte pk, `msg_len`-byte message, and
 5436-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.2.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 5436 bytes.
 */
int oxi_lms_sha256_m24_h25_w1_verify(const uint8_t *pk_ptr,
                                     const uint8_t *msg_ptr,
                                     uintptr_t msg_len,
                                     const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHA-256 M=24 H=25 W=2 variant.

 Reads 48-byte pk, `msg_len`-byte message, and
 3060-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.2.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 3060 bytes.
 */
int oxi_lms_sha256_m24_h25_w2_verify(const uint8_t *pk_ptr,
                                     const uint8_t *msg_ptr,
                                     uintptr_t msg_len,
                                     const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHA-256 M=24 H=25 W=4 variant.

 Reads 48-byte pk, `msg_len`-byte message, and
 1860-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.2.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1860 bytes.
 */
int oxi_lms_sha256_m24_h25_w4_verify(const uint8_t *pk_ptr,
                                     const uint8_t *msg_ptr,
                                     uintptr_t msg_len,
                                     const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHA-256 M=24 H=25 W=8 variant.

 Reads 48-byte pk, `msg_len`-byte message, and
 1260-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.2.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1260 bytes.
 */
int oxi_lms_sha256_m24_h25_w8_verify(const uint8_t *pk_ptr,
                                     const uint8_t *msg_ptr,
                                     uintptr_t msg_len,
                                     const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHAKE-256 M=32 H=5 W=1 variant.

 Reads 56-byte pk, `msg_len`-byte message, and
 8684-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.3.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 8684 bytes.
 */
int oxi_lms_shake_m32_h5_w1_verify(const uint8_t *pk_ptr,
                                   const uint8_t *msg_ptr,
                                   uintptr_t msg_len,
                                   const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHAKE-256 M=32 H=5 W=2 variant.

 Reads 56-byte pk, `msg_len`-byte message, and
 4460-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.3.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 4460 bytes.
 */
int oxi_lms_shake_m32_h5_w2_verify(const uint8_t *pk_ptr,
                                   const uint8_t *msg_ptr,
                                   uintptr_t msg_len,
                                   const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHAKE-256 M=32 H=5 W=4 variant.

 Reads 56-byte pk, `msg_len`-byte message, and
 2348-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.3.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 2348 bytes.
 */
int oxi_lms_shake_m32_h5_w4_verify(const uint8_t *pk_ptr,
                                   const uint8_t *msg_ptr,
                                   uintptr_t msg_len,
                                   const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHAKE-256 M=32 H=5 W=8 variant.

 Reads 56-byte pk, `msg_len`-byte message, and
 1292-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.3.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1292 bytes.
 */
int oxi_lms_shake_m32_h5_w8_verify(const uint8_t *pk_ptr,
                                   const uint8_t *msg_ptr,
                                   uintptr_t msg_len,
                                   const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHAKE-256 M=32 H=10 W=1 variant.

 Reads 56-byte pk, `msg_len`-byte message, and
 8844-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.3.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 8844 bytes.
 */
int oxi_lms_shake_m32_h10_w1_verify(const uint8_t *pk_ptr,
                                    const uint8_t *msg_ptr,
                                    uintptr_t msg_len,
                                    const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHAKE-256 M=32 H=10 W=2 variant.

 Reads 56-byte pk, `msg_len`-byte message, and
 4620-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.3.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 4620 bytes.
 */
int oxi_lms_shake_m32_h10_w2_verify(const uint8_t *pk_ptr,
                                    const uint8_t *msg_ptr,
                                    uintptr_t msg_len,
                                    const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHAKE-256 M=32 H=10 W=4 variant.

 Reads 56-byte pk, `msg_len`-byte message, and
 2508-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.3.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 2508 bytes.
 */
int oxi_lms_shake_m32_h10_w4_verify(const uint8_t *pk_ptr,
                                    const uint8_t *msg_ptr,
                                    uintptr_t msg_len,
                                    const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHAKE-256 M=32 H=10 W=8 variant.

 Reads 56-byte pk, `msg_len`-byte message, and
 1452-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.3.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1452 bytes.
 */
int oxi_lms_shake_m32_h10_w8_verify(const uint8_t *pk_ptr,
                                    const uint8_t *msg_ptr,
                                    uintptr_t msg_len,
                                    const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHAKE-256 M=32 H=15 W=1 variant.

 Reads 56-byte pk, `msg_len`-byte message, and
 9004-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.3.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 9004 bytes.
 */
int oxi_lms_shake_m32_h15_w1_verify(const uint8_t *pk_ptr,
                                    const uint8_t *msg_ptr,
                                    uintptr_t msg_len,
                                    const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHAKE-256 M=32 H=15 W=2 variant.

 Reads 56-byte pk, `msg_len`-byte message, and
 4780-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.3.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 4780 bytes.
 */
int oxi_lms_shake_m32_h15_w2_verify(const uint8_t *pk_ptr,
                                    const uint8_t *msg_ptr,
                                    uintptr_t msg_len,
                                    const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHAKE-256 M=32 H=15 W=4 variant.

 Reads 56-byte pk, `msg_len`-byte message, and
 2668-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.3.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 2668 bytes.
 */
int oxi_lms_shake_m32_h15_w4_verify(const uint8_t *pk_ptr,
                                    const uint8_t *msg_ptr,
                                    uintptr_t msg_len,
                                    const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHAKE-256 M=32 H=15 W=8 variant.

 Reads 56-byte pk, `msg_len`-byte message, and
 1612-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.3.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1612 bytes.
 */
int oxi_lms_shake_m32_h15_w8_verify(const uint8_t *pk_ptr,
                                    const uint8_t *msg_ptr,
                                    uintptr_t msg_len,
                                    const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHAKE-256 M=32 H=20 W=1 variant.

 Reads 56-byte pk, `msg_len`-byte message, and
 9164-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.3.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 9164 bytes.
 */
int oxi_lms_shake_m32_h20_w1_verify(const uint8_t *pk_ptr,
                                    const uint8_t *msg_ptr,
                                    uintptr_t msg_len,
                                    const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHAKE-256 M=32 H=20 W=2 variant.

 Reads 56-byte pk, `msg_len`-byte message, and
 4940-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.3.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 4940 bytes.
 */
int oxi_lms_shake_m32_h20_w2_verify(const uint8_t *pk_ptr,
                                    const uint8_t *msg_ptr,
                                    uintptr_t msg_len,
                                    const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHAKE-256 M=32 H=20 W=4 variant.

 Reads 56-byte pk, `msg_len`-byte message, and
 2828-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.3.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 2828 bytes.
 */
int oxi_lms_shake_m32_h20_w4_verify(const uint8_t *pk_ptr,
                                    const uint8_t *msg_ptr,
                                    uintptr_t msg_len,
                                    const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHAKE-256 M=32 H=20 W=8 variant.

 Reads 56-byte pk, `msg_len`-byte message, and
 1772-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.3.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1772 bytes.
 */
int oxi_lms_shake_m32_h20_w8_verify(const uint8_t *pk_ptr,
                                    const uint8_t *msg_ptr,
                                    uintptr_t msg_len,
                                    const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHAKE-256 M=32 H=25 W=1 variant.

 Reads 56-byte pk, `msg_len`-byte message, and
 9324-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.3.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 9324 bytes.
 */
int oxi_lms_shake_m32_h25_w1_verify(const uint8_t *pk_ptr,
                                    const uint8_t *msg_ptr,
                                    uintptr_t msg_len,
                                    const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHAKE-256 M=32 H=25 W=2 variant.

 Reads 56-byte pk, `msg_len`-byte message, and
 5100-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.3.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 5100 bytes.
 */
int oxi_lms_shake_m32_h25_w2_verify(const uint8_t *pk_ptr,
                                    const uint8_t *msg_ptr,
                                    uintptr_t msg_len,
                                    const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHAKE-256 M=32 H=25 W=4 variant.

 Reads 56-byte pk, `msg_len`-byte message, and
 2988-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.3.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 2988 bytes.
 */
int oxi_lms_shake_m32_h25_w4_verify(const uint8_t *pk_ptr,
                                    const uint8_t *msg_ptr,
                                    uintptr_t msg_len,
                                    const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHAKE-256 M=32 H=25 W=8 variant.

 Reads 56-byte pk, `msg_len`-byte message, and
 1932-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.3.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1932 bytes.
 */
int oxi_lms_shake_m32_h25_w8_verify(const uint8_t *pk_ptr,
                                    const uint8_t *msg_ptr,
                                    uintptr_t msg_len,
                                    const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHAKE-256 M=24 H=5 W=1 variant.

 Reads 48-byte pk, `msg_len`-byte message, and
 4956-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.4.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 4956 bytes.
 */
int oxi_lms_shake_m24_h5_w1_verify(const uint8_t *pk_ptr,
                                   const uint8_t *msg_ptr,
                                   uintptr_t msg_len,
                                   const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHAKE-256 M=24 H=5 W=2 variant.

 Reads 48-byte pk, `msg_len`-byte message, and
 2580-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.4.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 2580 bytes.
 */
int oxi_lms_shake_m24_h5_w2_verify(const uint8_t *pk_ptr,
                                   const uint8_t *msg_ptr,
                                   uintptr_t msg_len,
                                   const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHAKE-256 M=24 H=5 W=4 variant.

 Reads 48-byte pk, `msg_len`-byte message, and
 1380-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.4.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1380 bytes.
 */
int oxi_lms_shake_m24_h5_w4_verify(const uint8_t *pk_ptr,
                                   const uint8_t *msg_ptr,
                                   uintptr_t msg_len,
                                   const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHAKE-256 M=24 H=5 W=8 variant.

 Reads 48-byte pk, `msg_len`-byte message, and
 780-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.4.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 780 bytes.
 */
int oxi_lms_shake_m24_h5_w8_verify(const uint8_t *pk_ptr,
                                   const uint8_t *msg_ptr,
                                   uintptr_t msg_len,
                                   const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHAKE-256 M=24 H=10 W=1 variant.

 Reads 48-byte pk, `msg_len`-byte message, and
 5076-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.4.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 5076 bytes.
 */
int oxi_lms_shake_m24_h10_w1_verify(const uint8_t *pk_ptr,
                                    const uint8_t *msg_ptr,
                                    uintptr_t msg_len,
                                    const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHAKE-256 M=24 H=10 W=2 variant.

 Reads 48-byte pk, `msg_len`-byte message, and
 2700-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.4.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 2700 bytes.
 */
int oxi_lms_shake_m24_h10_w2_verify(const uint8_t *pk_ptr,
                                    const uint8_t *msg_ptr,
                                    uintptr_t msg_len,
                                    const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHAKE-256 M=24 H=10 W=4 variant.

 Reads 48-byte pk, `msg_len`-byte message, and
 1500-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.4.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1500 bytes.
 */
int oxi_lms_shake_m24_h10_w4_verify(const uint8_t *pk_ptr,
                                    const uint8_t *msg_ptr,
                                    uintptr_t msg_len,
                                    const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHAKE-256 M=24 H=10 W=8 variant.

 Reads 48-byte pk, `msg_len`-byte message, and
 900-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.4.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 900 bytes.
 */
int oxi_lms_shake_m24_h10_w8_verify(const uint8_t *pk_ptr,
                                    const uint8_t *msg_ptr,
                                    uintptr_t msg_len,
                                    const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHAKE-256 M=24 H=15 W=1 variant.

 Reads 48-byte pk, `msg_len`-byte message, and
 5196-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.4.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 5196 bytes.
 */
int oxi_lms_shake_m24_h15_w1_verify(const uint8_t *pk_ptr,
                                    const uint8_t *msg_ptr,
                                    uintptr_t msg_len,
                                    const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHAKE-256 M=24 H=15 W=2 variant.

 Reads 48-byte pk, `msg_len`-byte message, and
 2820-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.4.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 2820 bytes.
 */
int oxi_lms_shake_m24_h15_w2_verify(const uint8_t *pk_ptr,
                                    const uint8_t *msg_ptr,
                                    uintptr_t msg_len,
                                    const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHAKE-256 M=24 H=15 W=4 variant.

 Reads 48-byte pk, `msg_len`-byte message, and
 1620-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.4.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1620 bytes.
 */
int oxi_lms_shake_m24_h15_w4_verify(const uint8_t *pk_ptr,
                                    const uint8_t *msg_ptr,
                                    uintptr_t msg_len,
                                    const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHAKE-256 M=24 H=15 W=8 variant.

 Reads 48-byte pk, `msg_len`-byte message, and
 1020-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.4.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1020 bytes.
 */
int oxi_lms_shake_m24_h15_w8_verify(const uint8_t *pk_ptr,
                                    const uint8_t *msg_ptr,
                                    uintptr_t msg_len,
                                    const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHAKE-256 M=24 H=20 W=1 variant.

 Reads 48-byte pk, `msg_len`-byte message, and
 5316-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.4.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 5316 bytes.
 */
int oxi_lms_shake_m24_h20_w1_verify(const uint8_t *pk_ptr,
                                    const uint8_t *msg_ptr,
                                    uintptr_t msg_len,
                                    const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHAKE-256 M=24 H=20 W=2 variant.

 Reads 48-byte pk, `msg_len`-byte message, and
 2940-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.4.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 2940 bytes.
 */
int oxi_lms_shake_m24_h20_w2_verify(const uint8_t *pk_ptr,
                                    const uint8_t *msg_ptr,
                                    uintptr_t msg_len,
                                    const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHAKE-256 M=24 H=20 W=4 variant.

 Reads 48-byte pk, `msg_len`-byte message, and
 1740-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.4.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1740 bytes.
 */
int oxi_lms_shake_m24_h20_w4_verify(const uint8_t *pk_ptr,
                                    const uint8_t *msg_ptr,
                                    uintptr_t msg_len,
                                    const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHAKE-256 M=24 H=20 W=8 variant.

 Reads 48-byte pk, `msg_len`-byte message, and
 1140-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.4.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1140 bytes.
 */
int oxi_lms_shake_m24_h20_w8_verify(const uint8_t *pk_ptr,
                                    const uint8_t *msg_ptr,
                                    uintptr_t msg_len,
                                    const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHAKE-256 M=24 H=25 W=1 variant.

 Reads 48-byte pk, `msg_len`-byte message, and
 5436-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.4.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 5436 bytes.
 */
int oxi_lms_shake_m24_h25_w1_verify(const uint8_t *pk_ptr,
                                    const uint8_t *msg_ptr,
                                    uintptr_t msg_len,
                                    const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHAKE-256 M=24 H=25 W=2 variant.

 Reads 48-byte pk, `msg_len`-byte message, and
 3060-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.4.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 3060 bytes.
 */
int oxi_lms_shake_m24_h25_w2_verify(const uint8_t *pk_ptr,
                                    const uint8_t *msg_ptr,
                                    uintptr_t msg_len,
                                    const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHAKE-256 M=24 H=25 W=4 variant.

 Reads 48-byte pk, `msg_len`-byte message, and
 1860-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.4.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1860 bytes.
 */
int oxi_lms_shake_m24_h25_w4_verify(const uint8_t *pk_ptr,
                                    const uint8_t *msg_ptr,
                                    uintptr_t msg_len,
                                    const uint8_t *sig_ptr);

/*
 Verify an LMS signature for the SHAKE-256 M=24 H=25 W=8 variant.

 Reads 48-byte pk, `msg_len`-byte message, and
 1260-byte signature. Returns `Ok=0` for a valid signature,
 `TagMismatch=22` on any verification failure, a malformed key or
 signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
 `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
 not operational, or `AlgorithmRestricted=6` when the active profile does
 not admit the set.
 Spec: SP 800-208 §4.4.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1260 bytes.
 */
int oxi_lms_shake_m24_h25_w8_verify(const uint8_t *pk_ptr,
                                    const uint8_t *msg_ptr,
                                    uintptr_t msg_len,
                                    const uint8_t *sig_ptr);

/*
 Verify an XMSS signature under XMSS-SHA2_10_256 (SP 800-208,
 RFC 8391).

 Reads the 68-byte public key from `pk_ptr`, `msg_len` bytes from
 `msg_ptr`, and the 2500-byte signature from `sig_ptr`.

 Returns `OxiResult::Ok = 0` for a valid signature,
 `OxiResult::TagMismatch = 22` for any verification failure
 (a malformed key or signature included), `NullPointer = 10` if `pk_ptr`
 or `sig_ptr` is NULL or `msg_ptr` is NULL with a non-zero `msg_len`,
 `InvalidInput = 5` if `msg_len` exceeds `PTRDIFF_MAX`,
 `NotOperational = 1` when the module is not operational, or
 `AlgorithmRestricted = 6` when the active profile does not admit the set.

 # Safety

 Each non-NULL pointer must be valid for reads: `pk_ptr` of 68 bytes,
 `msg_ptr` of `msg_len` bytes and `sig_ptr` of 2500 bytes.
 */
int oxi_xmss_verify(const uint8_t *pk_ptr,
                    const uint8_t *msg_ptr,
                    uintptr_t msg_len,
                    const uint8_t *sig_ptr);

/*
 Allocate a new ECDSA P-256 private-key handle, generating its
 private scalar via the FIPS 186-5 §A.2.2 rejection sampler on
 `drbg`, deriving its public key, and running the IG 10.3.A
 pairwise consistency test against a fixed probe message before
 returning.

 On success, writes a heap-allocated handle pointer through
 `out_key` and returns `OxiResult::Ok = 0`. The caller owns the
 handle and MUST release it with
 [`oxi_ecdsa_p256_private_key_free`].

 Returns, in this order: `NullPointer = 10` for a NULL `drbg` or
 `out_key`; `InvalidInput = 5` for a DRBG handle instantiated by
 another process and `Uninstantiated = 8` for one with no
 current instantiation, both checked before the module state;
 `NotOperational = 1` when the module is not operational;
 `AlgorithmRestricted = 6` when the active
 profile does not admit ECDSA P-256 key generation; the DRBG's codes
 when it produces no output (`Busy = 32`, `EntropyUnavailable = 33`,
 `NotOperational = 1`); `RbgOutputRejected = 35` when the scalar
 sampler has rejected 64 draws; and `ConditionalTestFailed = 3` when the
 pairwise consistency test fails, after which the module is in its
 error state. On any failure `*out_key` is unchanged.

 # Safety

 `drbg` must be NULL or a live handle from [`oxi_hmac_drbg_sha256_new`],
 not in use by another call. `out_key` must be NULL or valid for the
 write of one `*mut OxiEcdsaP256PrivateKey`.
 */
int oxi_ecdsa_p256_private_key_new_generate(OxiHmacDrbgSha256 *drbg,
                                            OxiEcdsaP256PrivateKey **out_key);

/*
 Free an ECDSA P-256 private-key handle. NULL-safe.

 After this call the caller's pointer is dangling; the caller
 SHOULD set their pointer to NULL to avoid use-after-free.

 # Safety

 `key` must be either NULL or a pointer previously returned by
 [`oxi_ecdsa_p256_private_key_new_generate`] that has not yet
 been freed.
 */
void oxi_ecdsa_p256_private_key_free(OxiEcdsaP256PrivateKey *key);

/*
 Copy the uncompressed SEC1 public key (`0x04 || X(32) || Y(32)`,
 65 bytes) from an ECDSA P-256 private-key handle into the caller
 buffer.

 Returns `OxiResult::Ok = 0` on success;
 `OxiResult::NullPointer = 10` if either pointer is NULL.

 Returns `OxiResult::NotOperational = 1` outside the `Operational`
 state, including for a handle created before the module entered
 `Error`.

 # Safety

 `key` must be NULL or a live handle from
 [`oxi_ecdsa_p256_private_key_new_generate`]. `public_key_out` must be
 NULL or valid for writes of 65 bytes.
 */
int oxi_ecdsa_p256_private_key_public_key(const OxiEcdsaP256PrivateKey *key,
                                          uint8_t *public_key_out);

/*
 Sign `msg` with ECDSA P-256 + SHA-256 under the private-key
 handle, sampling a fresh per-signature nonce `k` from `drbg` via
 the FIPS 186-5 §A.3.2 rejection sampler. If the sampled `k`
 produces `r == 0` or `s == 0` (mathematically possible but
 astronomically unlikely; on the order of `2^(-256)` per draw),
 the call draws a fresh `k`, for at most 8 draws in all, before
 returning `OxiResult::InvalidInput = 5`. The bound and the result
 code are unproven: no test reaches them.

 On success, writes 64 bytes (`r(32) || s(32)`) into `sig_out`.

 Returns `OxiResult::NullPointer = 10` if `key`, `drbg` or `sig_out` is
 NULL, or `msg_ptr` is NULL with a non-zero `msg_len`. Returns
 `OxiResult::InvalidInput = 5` if `msg_len` exceeds `PTRDIFF_MAX` or 8
 draws of `k` give no non-zero `(r, s)`, and
 `OxiResult::RbgOutputRejected = 35` if the nonce sampler has rejected 64
 outputs of the DRBG for one `k`. Returns the DRBG's codes
 when it produces no output during nonce sampling: `Busy = 32` when its
 reseed waits too long on a seed path another thread holds;
 `EntropyUnavailable = 33` when the entropy source fails during that
 reseed, which puts the module in its error state; `NotOperational = 1`
 when the module leaves the operational state during the call. Returns
 `OxiResult::NotOperational = 1` if the FIPS module is not in the
 `Operational` state. Returns `OxiResult::AlgorithmRestricted = 6`
 if the active profile does not admit ECDSA P-256 signing.

 Returns `OxiResult::Uninstantiated = 8` if the DRBG handle has no
 current instantiation, and `OxiResult::InvalidInput = 5` if it was
 instantiated by another process; both are checked before the module state.

 # Safety

 `key` must be NULL or a live handle from
 [`oxi_ecdsa_p256_private_key_new_generate`]. `drbg` must be NULL or a
 live handle from [`oxi_hmac_drbg_sha256_new`]; the caller MUST serialise
 concurrent calls on the same `drbg` pointer, because every call mutates
 the DRBG's state. A non-NULL `msg_ptr` must be valid for reads of
 `msg_len` bytes, and a non-NULL `sig_out` for writes of 64 bytes.
 */
int oxi_ecdsa_p256_private_key_sign_sha256(const OxiEcdsaP256PrivateKey *key,
                                           OxiHmacDrbgSha256 *drbg,
                                           const uint8_t *msg_ptr,
                                           uintptr_t msg_len,
                                           uint8_t *sig_out);

/*
 Allocate a new ECDSA P-384 private-key handle, generating its
 private scalar via the FIPS 186-5 §A.2.2 rejection sampler on
 `drbg`, deriving its public key, and running the IG 10.3.A
 pairwise consistency test before returning.

 On success, writes a heap-allocated handle pointer through `out_key`
 and returns `OxiResult::Ok = 0`. The caller owns the handle and MUST
 release it with [`oxi_ecdsa_p384_private_key_free`].

 Returns, in this order: `NullPointer = 10` for a NULL `drbg` or
 `out_key`; `InvalidInput = 5` for a DRBG handle instantiated by
 another process and `Uninstantiated = 8` for one with no
 current instantiation, both checked before the module state;
 `NotOperational = 1` when the module is not operational;
 `AlgorithmRestricted = 6` when the active
 profile does not admit ECDSA P-384 key generation; the DRBG's codes
 when it produces no output (`Busy = 32`, `EntropyUnavailable = 33`,
 `NotOperational = 1`); `RbgOutputRejected = 35` when the scalar
 sampler has rejected 64 draws; and `ConditionalTestFailed = 3` when the
 pairwise consistency test fails, after which the module is in its
 error state. On any failure `*out_key` is unchanged.

 # Safety

 `drbg` must be NULL or a live handle from [`oxi_hmac_drbg_sha256_new`],
 not in use by another call. `out_key` must be NULL or valid for the
 write of one `*mut OxiEcdsaP384PrivateKey`.
 */
int oxi_ecdsa_p384_private_key_new_generate(OxiHmacDrbgSha256 *drbg,
                                            OxiEcdsaP384PrivateKey **out_key);

/*
 Free an ECDSA P-384 private-key handle. NULL-safe.

 After this call the caller's pointer is dangling; the caller
 SHOULD set their pointer to NULL to avoid use-after-free.

 # Safety

 `key` must be either NULL or a pointer previously returned by
 [`oxi_ecdsa_p384_private_key_new_generate`] that has not yet
 been freed.
 */
void oxi_ecdsa_p384_private_key_free(OxiEcdsaP384PrivateKey *key);

/*
 Copy the uncompressed SEC1 public key (`0x04 || X(48) || Y(48)`,
 97 bytes) from an ECDSA P-384 private-key handle into the caller
 buffer.

 Returns `OxiResult::Ok = 0` on success;
 `OxiResult::NullPointer = 10` if either pointer is NULL.

 Returns `OxiResult::NotOperational = 1` outside the `Operational`
 state, including for a handle created before the module entered
 `Error`.

 # Safety

 `key` must be NULL or a live handle from
 [`oxi_ecdsa_p384_private_key_new_generate`]. `public_key_out` must be
 NULL or valid for writes of 97 bytes.
 */
int oxi_ecdsa_p384_private_key_public_key(const OxiEcdsaP384PrivateKey *key,
                                          uint8_t *public_key_out);

/*
 Sign `msg` with ECDSA P-384 + SHA-384 under the private-key
 handle, sampling a fresh per-signature nonce `k` from `drbg`
 (unproven: no test compares two signatures) via the FIPS 186-5 §A.3.2
 rejection sampler. If the sampled `k` produces `r == 0` or `s == 0`, the call draws a fresh `k`, for at most 8 draws
 in all, before returning `OxiResult::InvalidInput = 5`. The bound and
 the result code are unproven: no test reaches them.

 On success, writes 96 bytes (`r(48) || s(48)`) into `sig_out`.

 Returns `OxiResult::NullPointer = 10` if `key`, `drbg` or `sig_out` is
 NULL, or `msg_ptr` is NULL with a non-zero `msg_len`. Returns
 `OxiResult::InvalidInput = 5` if `msg_len` exceeds `PTRDIFF_MAX` or 8
 draws of `k` give no non-zero `(r, s)`, and
 `OxiResult::RbgOutputRejected = 35` if the nonce sampler has rejected 64
 outputs of the DRBG for one `k`. Returns the DRBG's codes when it produces
 no output during nonce sampling: `Busy = 32` when its reseed waits too
 long on a seed path another thread holds; `EntropyUnavailable = 33`
 when the entropy source fails during that reseed, which puts the module
 in its error state; `NotOperational = 1` when the module leaves the
 operational state during the call. Returns `OxiResult::NotOperational
 = 1` if the FIPS module is not in the `Operational` state.
 Returns `OxiResult::AlgorithmRestricted = 6` if the active profile does
 not admit ECDSA P-384 signing.

 Returns `OxiResult::Uninstantiated = 8` if the DRBG handle has no
 current instantiation, and `OxiResult::InvalidInput = 5` if it was
 instantiated by another process; both are checked before the module state.

 # Safety

 `key` must be NULL or a live handle from
 [`oxi_ecdsa_p384_private_key_new_generate`]. `drbg` must be NULL or a
 live handle from [`oxi_hmac_drbg_sha256_new`]; the caller MUST serialise
 concurrent calls on the same `drbg` pointer, because every call mutates
 the DRBG's state. A non-NULL `msg_ptr` must be valid for reads of
 `msg_len` bytes, and a non-NULL `sig_out` for writes of 96 bytes.
 */
int oxi_ecdsa_p384_private_key_sign_sha384(const OxiEcdsaP384PrivateKey *key,
                                           OxiHmacDrbgSha256 *drbg,
                                           const uint8_t *msg_ptr,
                                           uintptr_t msg_len,
                                           uint8_t *sig_out);

/*
 Allocate a new RSA-2048 private-key handle, generating a fresh
 keypair via FIPS 186-5 §A.1.3 probable-prime generation, with the
 §B.3.1 Miller-Rabin test, on `drbg`,
 then running the IG 10.3.A pairwise consistency test on the CRT
 path (sign a fixed probe, verify with the public exponent) before
 returning. `e` must be odd and in `[65537, 2^64)`; in practice, pass
 `65537`.

 On success, writes a heap-allocated handle pointer through
 `out_key` and returns `OxiResult::Ok = 0`. The caller owns the
 handle and MUST release it with [`oxi_rsa_2048_private_key_free`].

 Returns, in this order: `NullPointer = 10` for a NULL `drbg` or
 `out_key`; `InvalidInput = 5` for a DRBG handle instantiated by
 another process and `Uninstantiated = 8` for one with no
 current instantiation, both checked before the module state;
 `NotOperational = 1` when the module is not operational;
 `AlgorithmRestricted = 6` when the active
 profile does not admit RSA-2048 key generation; `InvalidInput = 5`
 when `e` is even or below 65537 (unproven: no test separates the two
 conditions); the DRBG's codes when it produces no output (`Busy = 32`,
 `EntropyUnavailable = 33`, `NotOperational = 1`); `InvalidInput = 5` when prime
 sampling exceeds its retry budget; and
 `ConditionalTestFailed = 3` when the pairwise consistency test fails,
 after which the module is in its error state. On any failure
 `*out_key` is unchanged.

 # Safety

 `drbg` must be NULL or a live handle from [`oxi_hmac_drbg_sha256_new`],
 not in use by another call. `out_key` must be NULL or valid for the
 write of one `*mut OxiRsaPrivateKey2048`.
 */
int oxi_rsa_2048_private_key_new_generate(OxiHmacDrbgSha256 *drbg,
                                          uint64_t e,
                                          OxiRsaPrivateKey2048 **out_key);

/*
 Free an RSA-2048 private-key handle. NULL-safe.

 After this call the caller's pointer is dangling.

 # Safety

 `key` must be either NULL or a pointer previously returned by
 [`oxi_rsa_2048_private_key_new_generate`] that has not yet been
 freed.
 */
void oxi_rsa_2048_private_key_free(OxiRsaPrivateKey2048 *key);

/*
 Copy the public modulus `n` (256 bytes, big-endian) from an
 RSA-2048 private-key handle into the caller buffer.

 Returns `OxiResult::Ok = 0` on success;
 `OxiResult::NullPointer = 10` if either pointer is NULL.

 Returns `OxiResult::NotOperational = 1` outside the `Operational`
 state, including for a handle created before the module entered
 `Error`.

 # Safety

 `key` must be NULL or a live handle. `modulus_out` must be NULL or valid
 for writes of 256 bytes.
 */
int oxi_rsa_2048_modulus(const OxiRsaPrivateKey2048 *key, uint8_t *modulus_out);

/*
 Copy the public exponent `e` from an RSA-2048 private-key handle
 into the caller-supplied `uint64_t*`.

 Returns `OxiResult::Ok = 0` on success;
 `OxiResult::NullPointer = 10` if either pointer is NULL.

 Returns `OxiResult::NotOperational = 1` outside the `Operational`
 state, including for a handle created before the module entered
 `Error`.

 # Safety

 `key` must be NULL or a live handle. `e_out` must be NULL or valid for
 the write of one `uint64_t`.
 */
int oxi_rsa_2048_public_exponent(const OxiRsaPrivateKey2048 *key, uint64_t *e_out);

/*
 Sign `msg` with RSASSA-PKCS#1-v1.5 SHA-256 under the RSA-2048
 private-key handle (FIPS 186-5 §5.4 / RFC 8017 §8.2).
 Deterministic — signing the same `(key, msg)` twice produces
 byte-identical signatures.

 On success, writes 256 bytes into `sig_out` and returns `Ok = 0`.
 Otherwise returns `NullPointer = 10` if `key` or `sig_out` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`; `InvalidInput = 5` if
 `msg_len` exceeds `PTRDIFF_MAX`, the message is longer than 2^61 − 1
 bytes, the signing primitive rejects the key, or the signature does not
 verify under the public key;
 `NotOperational = 1` outside the `Operational` state, including for a
 handle created before the module entered `Error`; or
 `AlgorithmRestricted = 6` if the active profile does not admit RSA-2048
 PKCS#1 v1.5 signing. The signature is written only on success.

 # Safety

 `key` must be NULL or a live handle. A non-NULL `msg_ptr` must be valid
 for reads of `msg_len` bytes, and a non-NULL `sig_out` for writes of 256
 bytes.
 */
int oxi_rsa_2048_sign_pkcs1_v15_sha256(const OxiRsaPrivateKey2048 *key,
                                       const uint8_t *msg_ptr,
                                       uintptr_t msg_len,
                                       uint8_t *sig_out);

/*
 Sign `msg` with RSASSA-PSS SHA-256 under the RSA-2048 private-
 key handle, sampling a fresh 32-byte salt from `drbg` per call
 (FIPS 186-5 §5.4 / RFC 8017 §8.1).

 On success, writes 256 bytes into `sig_out` and returns `Ok = 0`.
 Otherwise returns `NullPointer = 10` if `key`, `drbg` or `sig_out` is
 NULL or `msg_ptr` is NULL with a non-zero `msg_len`; `InvalidInput = 5`
 if `msg_len` exceeds `PTRDIFF_MAX`; `Uninstantiated = 8` if the DRBG
 handle has no current instantiation, and `InvalidInput = 5` if it was
 instantiated by another process, both checked before the module state;
 `NotOperational = 1` outside the `Operational` state, including for a
 handle created before the module entered `Error`;
 `AlgorithmRestricted = 6` if the active profile does not admit RSA-2048
 PSS signing; the DRBG's codes when it produces no output (`Busy = 32`,
 `EntropyUnavailable = 33`, `NotOperational = 1`); or `InvalidInput = 5`
 if the message is longer than 2^61 − 1 bytes, the signing primitive
 rejects the key, or the signature does not verify under the public key.
 The signature is written only on success.

 # Safety

 `key` and `drbg` must each be NULL or a live handle; the caller MUST
 serialise concurrent calls on the same `drbg` pointer, because every call
 mutates the DRBG's state. A non-NULL `msg_ptr` must be valid for reads of
 `msg_len` bytes, and a non-NULL `sig_out` for writes of 256 bytes.
 */
int oxi_rsa_2048_sign_pss_sha256(const OxiRsaPrivateKey2048 *key,
                                 OxiHmacDrbgSha256 *drbg,
                                 const uint8_t *msg_ptr,
                                 uintptr_t msg_len,
                                 uint8_t *sig_out);

/*
 Encrypt `msg` with RSAES-OAEP SHA-256 against the RSA-2048
 public key `(n, e)`, sampling a fresh 32-byte seed from `drbg`
 per call (RFC 8017 §7.1). The ciphertext is fixed at 256 bytes
 regardless of message length. Maximum plaintext length is 190
 bytes (`k − 2·hLen − 2` with `k = 256`, `hLen = 32`).

 On success, writes 256 bytes into `ct_out` and returns `Ok = 0`.
 Otherwise returns `NullPointer = 10` if `drbg`, `n_ptr` or `ct_out` is
 NULL, or `label_ptr` or `msg_ptr` is NULL with a non-zero length;
 `InvalidInput = 5` if `label_len` or `msg_len` exceeds `PTRDIFF_MAX`;
 `Uninstantiated = 8` if the DRBG handle has no current instantiation, and
 `InvalidInput = 5` if it was instantiated by another process, both
 checked before the module state; `NotOperational = 1` if the module is
 not operational; `AlgorithmRestricted = 6` if the active profile does
 not admit RSA-2048 OAEP; the DRBG's codes when it produces no output
 (`Busy = 32`, `EntropyUnavailable = 33`, `NotOperational = 1`); or
 `InvalidInput = 5` if the modulus is rejected or `msg_len` exceeds
 190. The ciphertext is written only on success.

 `e` is not checked: it must be odd and at least 65537. With `e = 1` the
 output is the encoded message, which anyone can decode.

 # Safety

 `drbg` must be NULL or a live handle, not in use by another call. Each
 other non-NULL pointer must be valid: `n_ptr` for reads of 256 bytes, the
 big-endian modulus; `label_ptr` for reads of `label_len` bytes (use
 `NULL`/`0` for the empty label); `msg_ptr` for reads of `msg_len` bytes;
 and `ct_out` for writes of 256 bytes.
 */
int oxi_rsa_2048_oaep_encrypt_sha256(OxiHmacDrbgSha256 *drbg,
                                     const uint8_t *n_ptr,
                                     uint64_t e,
                                     const uint8_t *label_ptr,
                                     uintptr_t label_len,
                                     const uint8_t *msg_ptr,
                                     uintptr_t msg_len,
                                     uint8_t *ct_out);

/*
 Decrypt an RSAES-OAEP SHA-256 ciphertext under the RSA-2048
 private-key handle (RFC 8017 §7.1). The ciphertext is fixed at
 256 bytes; the recovered plaintext length is variable in
 `[0, 190]` and reported through `out_actual_len`.

 `out_max_len` must be ≥ 190 (the maximum possible plaintext for
 RSA-2048 OAEP-SHA-256). On success, the recovered plaintext is
 written into `out_ptr[0..*out_actual_len]` and `Ok = 0` is returned.

 Otherwise returns `NullPointer = 10` if `key`, `ct_ptr`, `out_ptr` or
 `out_actual_len` is NULL, or `label_ptr` is NULL with a non-zero
 `label_len`; `InvalidInput = 5` if `out_max_len` is below 190 or
 `label_len` exceeds `PTRDIFF_MAX`; `NotOperational = 1` outside the
 `Operational` state, including for a handle created before the module
 entered `Error`; or `AlgorithmRestricted = 6` if the active profile
 does not admit RSA-2048 OAEP. A ciphertext not below the modulus, a
 private-key operation whose result fails its check against the public
 key, and all OAEP decode failures (bad `Y` byte, `lHash'` mismatch,
 malformed `PS`, missing `0x01` delimiter, wrong label) return
 `InvalidInput = 5`, whichever check failed. That their timing does not
 distinguish the checks is unproven: the timing test measures valid
 encodings only. Nothing is written to `out_ptr` or
 `out_actual_len` on a failure.

 # Safety

 `key` must be NULL or a live handle. Each other non-NULL pointer must be
 valid: `label_ptr` for reads of `label_len` bytes, `ct_ptr` for reads of
 256 bytes, `out_ptr` for writes of `out_max_len` bytes, and
 `out_actual_len` for the write of one `uintptr_t`.
 */
int oxi_rsa_2048_oaep_decrypt_sha256(const OxiRsaPrivateKey2048 *key,
                                     const uint8_t *label_ptr,
                                     uintptr_t label_len,
                                     const uint8_t *ct_ptr,
                                     uint8_t *out_ptr,
                                     uintptr_t out_max_len,
                                     uintptr_t *out_actual_len);

/*
 Allocate a new RSA-3072 private-key handle, generating a fresh keypair
 via FIPS 186-5 §A.1.3 probable-prime generation, with the §B.3.1
 Miller-Rabin test, on `drbg`, then running
 the IG 10.3.A pairwise consistency test on the CRT path before
 returning. `e` must be odd and in `[65537, 2^64)`; in practice, pass
 `65537`.

 On success, writes a heap-allocated handle pointer through `out_key`
 and returns `OxiResult::Ok = 0`. The caller owns the handle and MUST
 release it with [`oxi_rsa_3072_private_key_free`].

 Returns, in this order: `NullPointer = 10` for a NULL `drbg` or
 `out_key`; `InvalidInput = 5` for a DRBG handle instantiated by
 another process and `Uninstantiated = 8` for one with no
 current instantiation, both checked before the module state;
 `NotOperational = 1` when the module is not operational;
 `AlgorithmRestricted = 6` when the active
 profile does not admit RSA-3072 key generation; `InvalidInput = 5`
 when `e` is even or below 65537 (unproven: the tests of the refusal do
 not check the code); the DRBG's codes when it produces no output
 (`Busy = 32`, `EntropyUnavailable = 33`, `NotOperational = 1`);
 `InvalidInput = 5` when prime
 sampling exceeds its retry budget; and
 `ConditionalTestFailed = 3` when the pairwise consistency test fails,
 after which the module is in its error state. On any failure
 `*out_key` is unchanged.

 # Safety

 `drbg` must be NULL or a live handle from [`oxi_hmac_drbg_sha256_new`],
 not in use by another call. `out_key` must be NULL or valid for the
 write of one `*mut OxiRsaPrivateKey3072`.
 */
int oxi_rsa_3072_private_key_new_generate(OxiHmacDrbgSha256 *drbg,
                                          uint64_t e,
                                          OxiRsaPrivateKey3072 **out_key);

/*
 Free an RSA-3072 private-key handle. NULL-safe.

 After this call the caller's pointer is dangling.

 # Safety

 `key` must be either NULL or a pointer previously returned by
 [`oxi_rsa_3072_private_key_new_generate`] that has not yet been
 freed.
 */
void oxi_rsa_3072_private_key_free(OxiRsaPrivateKey3072 *key);

/*
 Copy the public modulus `n` (384 bytes, big-endian) from an RSA-3072
 private-key handle into the caller buffer.

 Returns `OxiResult::Ok = 0` on success;
 `OxiResult::NullPointer = 10` if either pointer is NULL.

 Returns `OxiResult::NotOperational = 1` outside the `Operational`
 state, including for a handle created before the module entered
 `Error`.

 # Safety

 `key` must be NULL or a live handle. `modulus_out` must be NULL or valid
 for writes of 384 bytes.
 */
int oxi_rsa_3072_modulus(const OxiRsaPrivateKey3072 *key, uint8_t *modulus_out);

/*
 Copy the public exponent `e` from an RSA-3072 private-key handle into
 the caller-supplied `uint64_t*`.

 Returns `OxiResult::Ok = 0` on success;
 `OxiResult::NullPointer = 10` if either pointer is NULL.

 Returns `OxiResult::NotOperational = 1` outside the `Operational`
 state, including for a handle created before the module entered
 `Error`.

 # Safety

 `key` must be NULL or a live handle. `e_out` must be NULL or valid for
 the write of one `uint64_t`.
 */
int oxi_rsa_3072_public_exponent(const OxiRsaPrivateKey3072 *key, uint64_t *e_out);

/*
 Sign `msg` with RSASSA-PKCS#1-v1.5 SHA-256 under the RSA-3072
 private-key handle (FIPS 186-5 §5.4 / RFC 8017 §8.2). Deterministic:
 signing the same `(key, msg)` twice produces byte-identical signatures.

 On success, writes 384 bytes into `sig_out` and returns `Ok = 0`.
 Otherwise returns `NullPointer = 10` if `key` or `sig_out` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`; `InvalidInput = 5` if
 `msg_len` exceeds `PTRDIFF_MAX`, the message is longer than 2^61 − 1
 bytes, the signing primitive rejects the key, or the signature does not
 verify under the public key;
 `NotOperational = 1` outside the `Operational` state, including for a
 handle created before the module entered `Error`; or
 `AlgorithmRestricted = 6` if the active profile does not admit RSA-3072
 PKCS#1 v1.5 signing. The signature is written only on success.

 # Safety

 `key` must be NULL or a live handle. A non-NULL `msg_ptr` must be valid
 for reads of `msg_len` bytes, and a non-NULL `sig_out` for writes of 384
 bytes.
 */
int oxi_rsa_3072_sign_pkcs1_v15_sha256(const OxiRsaPrivateKey3072 *key,
                                       const uint8_t *msg_ptr,
                                       uintptr_t msg_len,
                                       uint8_t *sig_out);

/*
 Sign `msg` with RSASSA-PSS SHA-256 under the RSA-3072 private-key
 handle, sampling a fresh 32-byte salt from `drbg` per call (FIPS 186-5
 §5.4 / RFC 8017 §8.1).

 On success, writes 384 bytes into `sig_out` and returns `Ok = 0`.
 Otherwise returns `NullPointer = 10` if `key`, `drbg` or `sig_out` is
 NULL or `msg_ptr` is NULL with a non-zero `msg_len`; `InvalidInput = 5`
 if `msg_len` exceeds `PTRDIFF_MAX`; `Uninstantiated = 8` if the DRBG
 handle has no current instantiation, and `InvalidInput = 5` if it was
 instantiated by another process, both checked before the module state;
 `NotOperational = 1` outside the `Operational` state, including for a
 handle created before the module entered `Error`;
 `AlgorithmRestricted = 6` if the active profile does not admit RSA-3072
 PSS signing; the DRBG's codes when it produces no output (`Busy = 32`,
 `EntropyUnavailable = 33`, `NotOperational = 1`); or `InvalidInput = 5`
 if the message is longer than 2^61 − 1 bytes, the signing primitive
 rejects the key, or the signature does not verify under the public key.
 The signature is written only on success.

 # Safety

 `key` and `drbg` must each be NULL or a live handle; the caller MUST
 serialise concurrent calls on the same `drbg` pointer, because every call
 mutates the DRBG's state. A non-NULL `msg_ptr` must be valid for reads of
 `msg_len` bytes, and a non-NULL `sig_out` for writes of 384 bytes.
 */
int oxi_rsa_3072_sign_pss_sha256(const OxiRsaPrivateKey3072 *key,
                                 OxiHmacDrbgSha256 *drbg,
                                 const uint8_t *msg_ptr,
                                 uintptr_t msg_len,
                                 uint8_t *sig_out);

/*
 Encrypt `msg` with RSAES-OAEP SHA-256 against the RSA-3072
 public key `(n, e)`, DRBG-sampled seed. Maximum plaintext length
 is 318 bytes (`k − 2·hLen − 2` with `k = 384`, `hLen = 32`).
 Ciphertext is fixed at 384 bytes (RFC 8017 §7.1).

 On success, writes 384 bytes into `ct_out` and returns `Ok = 0`.
 Otherwise returns `NullPointer = 10` if `drbg`, `n_ptr` or `ct_out` is
 NULL, or `label_ptr` or `msg_ptr` is NULL with a non-zero length;
 `InvalidInput = 5` if `label_len` or `msg_len` exceeds `PTRDIFF_MAX`;
 `Uninstantiated = 8` if the DRBG handle has no current instantiation, and
 `InvalidInput = 5` if it was instantiated by another process, both
 checked before the module state; `NotOperational = 1` if the module is
 not operational; `AlgorithmRestricted = 6` if the active profile does
 not admit RSA-3072 OAEP; the DRBG's codes when it produces no output
 (`Busy = 32`, `EntropyUnavailable = 33`, `NotOperational = 1`); or
 `InvalidInput = 5` if the modulus is rejected or `msg_len` exceeds
 318. The ciphertext is written only on success.

 `e` is not checked: it must be odd and at least 65537. With `e = 1` the
 output is the encoded message, which anyone can decode.

 # Safety

 `drbg` must be NULL or a live handle, not in use by another call. Each
 other non-NULL pointer must be valid: `n_ptr` for reads of 384 bytes, the
 big-endian modulus; `label_ptr` for reads of `label_len` bytes (use
 `NULL`/`0` for the empty label); `msg_ptr` for reads of `msg_len` bytes;
 and `ct_out` for writes of 384 bytes.
 */
int oxi_rsa_3072_oaep_encrypt_sha256(OxiHmacDrbgSha256 *drbg,
                                     const uint8_t *n_ptr,
                                     uint64_t e,
                                     const uint8_t *label_ptr,
                                     uintptr_t label_len,
                                     const uint8_t *msg_ptr,
                                     uintptr_t msg_len,
                                     uint8_t *ct_out);

/*
 Decrypt an RSAES-OAEP SHA-256 ciphertext under the RSA-3072
 private-key handle (RFC 8017 §7.1). The ciphertext is fixed at 384
 bytes; the recovered plaintext length is variable in `[0, 318]` and
 reported through `out_actual_len`.

 `out_max_len` must be ≥ 318 (the maximum possible plaintext for
 RSA-3072 OAEP-SHA-256). On success, the recovered plaintext is written
 into `out_ptr[0..*out_actual_len]` and `Ok = 0` is returned.

 Otherwise returns `NullPointer = 10` if `key`, `ct_ptr`, `out_ptr` or
 `out_actual_len` is NULL, or `label_ptr` is NULL with a non-zero
 `label_len`; `InvalidInput = 5` if `out_max_len` is below 318 or
 `label_len` exceeds `PTRDIFF_MAX`; `NotOperational = 1` outside the
 `Operational` state, including for a handle created before the module
 entered `Error`; or `AlgorithmRestricted = 6` if the active profile
 does not admit RSA-3072 OAEP. A ciphertext not below the modulus, a
 private-key operation whose result fails its check against the public
 key, and all OAEP decode failures (bad `Y` byte, `lHash'` mismatch,
 malformed `PS`, missing `0x01` delimiter, wrong label) return
 `InvalidInput = 5`, whichever check failed. That their timing does not
 distinguish the checks is unproven: the timing test measures valid
 encodings only. Nothing is written to `out_ptr` or
 `out_actual_len` on a failure.

 # Safety

 `key` must be NULL or a live handle. Each other non-NULL pointer must be
 valid: `label_ptr` for reads of `label_len` bytes, `ct_ptr` for reads of
 384 bytes, `out_ptr` for writes of `out_max_len` bytes, and
 `out_actual_len` for the write of one `uintptr_t`.
 */
int oxi_rsa_3072_oaep_decrypt_sha256(const OxiRsaPrivateKey3072 *key,
                                     const uint8_t *label_ptr,
                                     uintptr_t label_len,
                                     const uint8_t *ct_ptr,
                                     uint8_t *out_ptr,
                                     uintptr_t out_max_len,
                                     uintptr_t *out_actual_len);

/*
 Allocate a new RSA-4096 private-key handle, generating a fresh keypair
 via FIPS 186-5 §A.1.3 probable-prime generation, with the §B.3.1
 Miller-Rabin test, on `drbg`, then running
 the IG 10.3.A pairwise consistency test on the CRT path before
 returning. `e` must be odd and in `[65537, 2^64)`; in practice, pass
 `65537`.

 On success, writes a heap-allocated handle pointer through `out_key`
 and returns `OxiResult::Ok = 0`. The caller owns the handle and MUST
 release it with [`oxi_rsa_4096_private_key_free`].

 Returns, in this order: `NullPointer = 10` for a NULL `drbg` or
 `out_key`; `InvalidInput = 5` for a DRBG handle instantiated by
 another process and `Uninstantiated = 8` for one with no
 current instantiation, both checked before the module state;
 `NotOperational = 1` when the module is not operational;
 `AlgorithmRestricted = 6` when the active
 profile does not admit RSA-4096 key generation; `InvalidInput = 5`
 when `e` is even or below 65537 (unproven: the tests of the refusal do
 not check the code); the DRBG's codes when it produces no output
 (`Busy = 32`, `EntropyUnavailable = 33`, `NotOperational = 1`);
 `InvalidInput = 5` when prime
 sampling exceeds its retry budget; and
 `ConditionalTestFailed = 3` when the pairwise consistency test fails,
 after which the module is in its error state. On any failure
 `*out_key` is unchanged.

 # Safety

 `drbg` must be NULL or a live handle from [`oxi_hmac_drbg_sha256_new`],
 not in use by another call. `out_key` must be NULL or valid for the
 write of one `*mut OxiRsaPrivateKey4096`.
 */
int oxi_rsa_4096_private_key_new_generate(OxiHmacDrbgSha256 *drbg,
                                          uint64_t e,
                                          OxiRsaPrivateKey4096 **out_key);

/*
 Free an RSA-4096 private-key handle. NULL-safe.

 After this call the caller's pointer is dangling.

 # Safety

 `key` must be either NULL or a pointer previously returned by
 [`oxi_rsa_4096_private_key_new_generate`] that has not yet been
 freed.
 */
void oxi_rsa_4096_private_key_free(OxiRsaPrivateKey4096 *key);

/*
 Copy the public modulus `n` (512 bytes, big-endian) from an RSA-4096
 private-key handle into the caller buffer.

 Returns `OxiResult::Ok = 0` on success;
 `OxiResult::NullPointer = 10` if either pointer is NULL.

 Returns `OxiResult::NotOperational = 1` outside the `Operational`
 state, including for a handle created before the module entered
 `Error`.

 # Safety

 `key` must be NULL or a live handle. `modulus_out` must be NULL or valid
 for writes of 512 bytes.
 */
int oxi_rsa_4096_modulus(const OxiRsaPrivateKey4096 *key, uint8_t *modulus_out);

/*
 Copy the public exponent `e` from an RSA-4096 private-key handle into
 the caller-supplied `uint64_t*`.

 Returns `OxiResult::Ok = 0` on success;
 `OxiResult::NullPointer = 10` if either pointer is NULL.

 Returns `OxiResult::NotOperational = 1` outside the `Operational`
 state, including for a handle created before the module entered
 `Error`.

 # Safety

 `key` must be NULL or a live handle. `e_out` must be NULL or valid for
 the write of one `uint64_t`.
 */
int oxi_rsa_4096_public_exponent(const OxiRsaPrivateKey4096 *key, uint64_t *e_out);

/*
 Sign `msg` with RSASSA-PKCS#1-v1.5 SHA-256 under the RSA-4096
 private-key handle (FIPS 186-5 §5.4 / RFC 8017 §8.2). Deterministic:
 signing the same `(key, msg)` twice produces byte-identical signatures.

 On success, writes 512 bytes into `sig_out` and returns `Ok = 0`.
 Otherwise returns `NullPointer = 10` if `key` or `sig_out` is NULL or
 `msg_ptr` is NULL with a non-zero `msg_len`; `InvalidInput = 5` if
 `msg_len` exceeds `PTRDIFF_MAX`, the message is longer than 2^61 − 1
 bytes, the signing primitive rejects the key, or the signature does not
 verify under the public key;
 `NotOperational = 1` outside the `Operational` state, including for a
 handle created before the module entered `Error`; or
 `AlgorithmRestricted = 6` if the active profile does not admit RSA-4096
 PKCS#1 v1.5 signing. The signature is written only on success.

 # Safety

 `key` must be NULL or a live handle. A non-NULL `msg_ptr` must be valid
 for reads of `msg_len` bytes, and a non-NULL `sig_out` for writes of 512
 bytes.
 */
int oxi_rsa_4096_sign_pkcs1_v15_sha256(const OxiRsaPrivateKey4096 *key,
                                       const uint8_t *msg_ptr,
                                       uintptr_t msg_len,
                                       uint8_t *sig_out);

/*
 Sign `msg` with RSASSA-PSS SHA-256 under the RSA-4096 private-key
 handle, sampling a fresh 32-byte salt from `drbg` per call (FIPS 186-5
 §5.4 / RFC 8017 §8.1).

 On success, writes 512 bytes into `sig_out` and returns `Ok = 0`.
 Otherwise returns `NullPointer = 10` if `key`, `drbg` or `sig_out` is
 NULL or `msg_ptr` is NULL with a non-zero `msg_len`; `InvalidInput = 5`
 if `msg_len` exceeds `PTRDIFF_MAX`; `Uninstantiated = 8` if the DRBG
 handle has no current instantiation, and `InvalidInput = 5` if it was
 instantiated by another process, both checked before the module state;
 `NotOperational = 1` outside the `Operational` state, including for a
 handle created before the module entered `Error`;
 `AlgorithmRestricted = 6` if the active profile does not admit RSA-4096
 PSS signing; the DRBG's codes when it produces no output (`Busy = 32`,
 `EntropyUnavailable = 33`, `NotOperational = 1`); or `InvalidInput = 5`
 if the message is longer than 2^61 − 1 bytes, the signing primitive
 rejects the key, or the signature does not verify under the public key.
 The signature is written only on success.

 # Safety

 `key` and `drbg` must each be NULL or a live handle; the caller MUST
 serialise concurrent calls on the same `drbg` pointer, because every call
 mutates the DRBG's state. A non-NULL `msg_ptr` must be valid for reads of
 `msg_len` bytes, and a non-NULL `sig_out` for writes of 512 bytes.
 */
int oxi_rsa_4096_sign_pss_sha256(const OxiRsaPrivateKey4096 *key,
                                 OxiHmacDrbgSha256 *drbg,
                                 const uint8_t *msg_ptr,
                                 uintptr_t msg_len,
                                 uint8_t *sig_out);

/*
 Encrypt `msg` with RSAES-OAEP SHA-256 against the RSA-4096
 public key `(n, e)`, DRBG-sampled seed. Maximum plaintext length
 is 446 bytes (`k − 2·hLen − 2` with `k = 512`, `hLen = 32`).
 Ciphertext is fixed at 512 bytes (RFC 8017 §7.1).

 On success, writes 512 bytes into `ct_out` and returns `Ok = 0`.
 Otherwise returns `NullPointer = 10` if `drbg`, `n_ptr` or `ct_out` is
 NULL, or `label_ptr` or `msg_ptr` is NULL with a non-zero length;
 `InvalidInput = 5` if `label_len` or `msg_len` exceeds `PTRDIFF_MAX`;
 `Uninstantiated = 8` if the DRBG handle has no current instantiation, and
 `InvalidInput = 5` if it was instantiated by another process, both
 checked before the module state; `NotOperational = 1` if the module is
 not operational; `AlgorithmRestricted = 6` if the active profile does
 not admit RSA-4096 OAEP; the DRBG's codes when it produces no output
 (`Busy = 32`, `EntropyUnavailable = 33`, `NotOperational = 1`); or
 `InvalidInput = 5` if the modulus is rejected or `msg_len` exceeds
 446. The ciphertext is written only on success.

 `e` is not checked: it must be odd and at least 65537. With `e = 1` the
 output is the encoded message, which anyone can decode.

 # Safety

 `drbg` must be NULL or a live handle, not in use by another call. Each
 other non-NULL pointer must be valid: `n_ptr` for reads of 512 bytes, the
 big-endian modulus; `label_ptr` for reads of `label_len` bytes (use
 `NULL`/`0` for the empty label); `msg_ptr` for reads of `msg_len` bytes;
 and `ct_out` for writes of 512 bytes.
 */
int oxi_rsa_4096_oaep_encrypt_sha256(OxiHmacDrbgSha256 *drbg,
                                     const uint8_t *n_ptr,
                                     uint64_t e,
                                     const uint8_t *label_ptr,
                                     uintptr_t label_len,
                                     const uint8_t *msg_ptr,
                                     uintptr_t msg_len,
                                     uint8_t *ct_out);

/*
 Decrypt an RSAES-OAEP SHA-256 ciphertext under the RSA-4096
 private-key handle (RFC 8017 §7.1). The ciphertext is fixed at 512
 bytes; the recovered plaintext length is variable in `[0, 446]` and
 reported through `out_actual_len`.

 `out_max_len` must be ≥ 446 (the maximum possible plaintext for
 RSA-4096 OAEP-SHA-256). On success, the recovered plaintext is written
 into `out_ptr[0..*out_actual_len]` and `Ok = 0` is returned.

 Otherwise returns `NullPointer = 10` if `key`, `ct_ptr`, `out_ptr` or
 `out_actual_len` is NULL, or `label_ptr` is NULL with a non-zero
 `label_len`; `InvalidInput = 5` if `out_max_len` is below 446 or
 `label_len` exceeds `PTRDIFF_MAX`; `NotOperational = 1` outside the
 `Operational` state, including for a handle created before the module
 entered `Error`; or `AlgorithmRestricted = 6` if the active profile
 does not admit RSA-4096 OAEP. A ciphertext not below the modulus, a
 private-key operation whose result fails its check against the public
 key, and all OAEP decode failures (bad `Y` byte, `lHash'` mismatch,
 malformed `PS`, missing `0x01` delimiter, wrong label) return
 `InvalidInput = 5`, whichever check failed. That their timing does not
 distinguish the checks is unproven: the timing test measures valid
 encodings only. Nothing is written to `out_ptr` or
 `out_actual_len` on a failure.

 # Safety

 `key` must be NULL or a live handle. Each other non-NULL pointer must be
 valid: `label_ptr` for reads of `label_len` bytes, `ct_ptr` for reads of
 512 bytes, `out_ptr` for writes of `out_max_len` bytes, and
 `out_actual_len` for the write of one `uintptr_t`.
 */
int oxi_rsa_4096_oaep_decrypt_sha256(const OxiRsaPrivateKey4096 *key,
                                     const uint8_t *label_ptr,
                                     uintptr_t label_len,
                                     const uint8_t *ct_ptr,
                                     uint8_t *out_ptr,
                                     uintptr_t out_max_len,
                                     uintptr_t *out_actual_len);

/*
 Construct an AES-GCM key handle from `key_len` bytes of key material,
 with a count of 0 and a limit of 2^32 encryptions (SP 800-38D §8.3).

 On success the handle is written to `*out`; release it with
 [`oxi_aes_gcm_key_free`]. A NULL `key` or `out` returns
 `NullPointer = 10`, whatever `key_len` is, and an `out` that overlaps
 `key` returns `InvalidInput = 5`. A module that is not operational
 returns `NotOperational = 1`, and a failed allocation `Internal = 255`.
 Then a `key_len` other than 16, 24 or 32 returns `InvalidInput = 5`, and
 a key size the active profile does not permit `AlgorithmRestricted = 6`.
 The module state is read again before the handle is written: when the
 module has failed, the key is zeroized and released and
 `NotOperational = 1` is returned. On any failure `*out` is unchanged.
 The buffer contract of every `oxi_aes_*` function, this one included, is
 stated at the top of this header.

 # Safety

 `key` must be NULL or valid for reads of `key_len` bytes; `out` must be
 NULL or valid for a write of one pointer.
 */
int oxi_aes_gcm_key_new(const uint8_t *key, uintptr_t key_len, OxiAesGcmKey **out);

/*
 Construct an AES-GCM key handle as [`oxi_aes_gcm_key_new`] does, with
 its count preloaded to `used`: the encryptions earlier instances of the
 same key bytes performed, as read from [`oxi_aes_gcm_key_invocations`].

 The codes are those of [`oxi_aes_gcm_key_new`], in its order:
 `NullPointer = 10` for a NULL `key`, whatever `key_len` is, or `out`;
 `InvalidInput = 5`; `NotOperational = 1`; `Internal = 255` for a failed
 allocation; `InvalidInput = 5` for the `key_len`; and
 `AlgorithmRestricted = 6`. After them a `used` above 2^32 returns
 `InvalidInput = 5`, and a module that fails while the key is built
 `NotOperational = 1`. A `used` of 2^32 builds a key that is already
 exhausted. On any failure `*out` is unchanged. The operator sums the
 counts of every instance of one key and establishes a new key before the
 sum reaches 2^32; the module sees one instance only.

 # Safety

 As for [`oxi_aes_gcm_key_new`].
 */
int oxi_aes_gcm_key_new_with_count(const uint8_t *key,
                                   uintptr_t key_len,
                                   uint64_t used,
                                   OxiAesGcmKey **out);

/*
 Construct an AES-GCM key handle as [`oxi_aes_gcm_key_new`] does, with
 a count of 0 and a limit of `limit` encryptions: this instance's share
 of the 2^32 permitted under the key bytes.

 The codes are those of [`oxi_aes_gcm_key_new`], in its order:
 `NullPointer = 10` for a NULL `key`, whatever `key_len` is, or `out`;
 `InvalidInput = 5`; `NotOperational = 1`; `Internal = 255` for a failed
 allocation; `InvalidInput = 5` for the `key_len`; and
 `AlgorithmRestricted = 6`. After them a `limit` of 0 or above 2^32
 returns `InvalidInput = 5`, and a module that fails while the key is
 built `NotOperational = 1`. On any failure `*out` is unchanged. The
 operator keeps the sum of the shares of one key at or below 2^32; the
 module does not see the other instances.

 # Safety

 As for [`oxi_aes_gcm_key_new`].
 */
int oxi_aes_gcm_key_new_with_limit(const uint8_t *key,
                                   uintptr_t key_len,
                                   uint64_t limit,
                                   OxiAesGcmKey **out);

/*
 Write to `*out` the number of encryptions reserved under the handle,
 including any preloaded by [`oxi_aes_gcm_key_new_with_count`].

 A NULL `key` or `out` returns `NullPointer = 10`. A handle of another
 mode, or an `out` that overlaps the handle, returns `InvalidInput = 5`.
 A module that is not operational returns `NotOperational = 1`.

 # Safety

 `key` must be NULL or a live key handle; `out` must be NULL or valid for
 a write of one `uint64_t`.
 */
int oxi_aes_gcm_key_invocations(const OxiAesGcmKey *key, uint64_t *out);

/*
 Free an AES-GCM key handle, zeroizing its key schedule. NULL frees
 nothing. A handle of another mode frees nothing and stays live, to be
 freed by its own mode's `_key_free`.

 # Safety

 `key` must be NULL or a live key handle that no other thread is using.
 An AES-GCM handle is dangling once the call returns.
 */
void oxi_aes_gcm_key_free(OxiAesGcmKey *key);

/*
 AES-GCM authenticated encryption (SP 800-38D §7.1) under a 96-bit IV the
 module draws from the caller's DRBG handle (SP 800-38D §8.2.2).

 Buffers: `aad`, `aad_len` bytes; `plaintext`, `pt_len` bytes;
 `ciphertext`, `pt_len` writable bytes; `iv_out`, 12 writable bytes;
 `tag_out`, 16 writable bytes. `aad`, `plaintext` and `ciphertext` may be
 NULL with a length of 0. A NULL `key`, `drbg`, `iv_out` or `tag_out`
 returns `NullPointer = 10`. No range may overlap a writable range or
 either handle, and the DRBG handle may not be the key handle: an
 overlap, in-place encryption included, returns `InvalidInput = 5`, as do
 a handle of another mode and a NULL pointer with a non-zero length. A
 module that is not operational returns `NotOperational = 1`.

 The DRBG handle is then taken as `oxi_drbg_generate` takes it, before
 the lengths are checked and before an invocation is spent: one the
 active profile does not permit returns `AlgorithmRestricted = 6`, one
 inherited from another process `InvalidInput = 5`, and one in use
 `Busy = 32`. Plaintext longer than 2^36 − 32 bytes then returns
 `InvalidPayloadLength = 26`, and AAD longer than 2^61 − 1 bytes
 `InvalidAadLength = 27`.

 Staging memory that cannot be had returns `Internal = 255`. A key that
 has reached its limit returns `KeyExhausted = 34` before any IV is
 drawn, and stays exhausted. An encryption whose IV draw fails has spent
 one invocation: a DRBG handle with no current instantiation returns
 `Uninstantiated = 8`, one whose reseed finds the entropy source busy
 returns `Busy = 32`, which costs the invocation that a handle in use
 does not, and one whose reseed fails returns `EntropyUnavailable = 33`
 with the module in its error state. The module state is read again
 before each output is written: when the module has failed,
 `NotOperational = 1` is returned. On success the ciphertext, the IV and
 the tag are written. On any failure nothing of them survives in the
 caller's buffers: an output copied before a later copy is refused is
 zeroed.

 # Safety

 `key` must be NULL or a live key handle, `drbg` NULL or a live handle
 from a `_new_rbg` function, and every non-NULL buffer valid for its
 stated length.
 */
int oxi_aes_gcm_seal(const OxiAesGcmKey *key,
                     OxiDrbg *drbg,
                     const uint8_t *aad,
                     uintptr_t aad_len,
                     const uint8_t *plaintext,
                     uintptr_t pt_len,
                     uint8_t *ciphertext,
                     uint8_t *iv_out,
                     uint8_t *tag_out);

/*
 AES-GCM authenticated decryption (SP 800-38D §7.2).

 Buffers: `iv`, 12 bytes; `aad`, `aad_len` bytes; `ciphertext`, `ct_len`
 bytes; `tag`, 16 bytes; `plaintext`, `ct_len` writable bytes. `aad`,
 `ciphertext` and `plaintext` may be NULL with a length of 0. A NULL
 `key`, `iv` or `tag` returns `NullPointer = 10`. No range may overlap
 `plaintext` or the handle: an overlap returns `InvalidInput = 5`, as do
 a handle of another mode and a NULL pointer with a non-zero length. A
 module that is not operational returns `NotOperational = 1`.

 Ciphertext longer than 2^36 − 32 bytes then returns
 `InvalidPayloadLength = 26`, and AAD longer than 2^61 − 1 bytes
 `InvalidAadLength = 27`. Staging memory that cannot be had returns
 `Internal = 255`, and a tag that does not verify `TagMismatch = 22`. The
 module state is read again after the comparison: when the module has
 failed, `NotOperational = 1` is returned in place of 0 and of 22.
 Decryption does not count against the key's limit. The plaintext is
 written only on success; on any failure nothing is.

 # Safety

 `key` must be NULL or a live key handle, and every non-NULL buffer valid
 for its stated length.
 */
int oxi_aes_gcm_open(const OxiAesGcmKey *key,
                     const uint8_t *iv,
                     const uint8_t *aad,
                     uintptr_t aad_len,
                     const uint8_t *ciphertext,
                     uintptr_t ct_len,
                     const uint8_t *tag,
                     uint8_t *plaintext);

/*
 Construct an AES-CCM key handle from `key_len` bytes of key material
 with a tag length of `tag_len` bytes, fixed for the key (SP 800-38C
 §5.3), and an invocation count of 0.

 On success the handle is written to `*out`; release it with
 [`oxi_aes_ccm_key_free`]. A NULL `key` or `out` returns
 `NullPointer = 10`, whatever `key_len` is, and an `out` that overlaps
 `key` returns `InvalidInput = 5`. A module that is not operational
 returns `NotOperational = 1`, and a failed allocation `Internal = 255`.
 Then a `key_len` other than 16, 24 or 32 returns `InvalidInput = 5`, a
 key size the active profile does not permit `AlgorithmRestricted = 6`,
 and a `tag_len` other than 8, 10, 12, 14 or 16 `InvalidInput = 5`. The
 module state is read again before the handle is written: when the module
 has failed, the key is zeroized and released and `NotOperational = 1` is
 returned. On any failure `*out` is unchanged.

 # Safety

 `key` must be NULL or valid for reads of `key_len` bytes; `out` must be
 NULL or valid for a write of one pointer.
 */
int oxi_aes_ccm_key_new(const uint8_t *key,
                        uintptr_t key_len,
                        uintptr_t tag_len,
                        OxiAesCcmKey **out);

/*
 Construct an AES-CCM key handle as [`oxi_aes_ccm_key_new`] does, with
 its count preloaded to `used`: the block-cipher invocations earlier
 instances of the same key bytes performed, as read from
 [`oxi_aes_ccm_key_invocations`].

 The codes are those of [`oxi_aes_ccm_key_new`], in its order:
 `NullPointer = 10` for a NULL `key`, whatever `key_len` is, or `out`;
 `InvalidInput = 5`; `NotOperational = 1`; `Internal = 255` for a failed
 allocation; `InvalidInput = 5` for the `key_len`;
 `AlgorithmRestricted = 6`; and `InvalidInput = 5` for the `tag_len`.
 After them a `used` above 2^61 returns `InvalidInput = 5`, and a module
 that fails while the key is built `NotOperational = 1`. On any failure
 `*out` is unchanged.

 # Safety

 As for [`oxi_aes_ccm_key_new`].
 */
int oxi_aes_ccm_key_new_with_count(const uint8_t *key,
                                   uintptr_t key_len,
                                   uintptr_t tag_len,
                                   uint64_t used,
                                   OxiAesCcmKey **out);

/*
 Write to `*out` the number of block-cipher invocations reserved under the
 handle, including any preloaded by [`oxi_aes_ccm_key_new_with_count`].

 A NULL `key` or `out` returns `NullPointer = 10`. A handle of another
 mode, or an `out` that overlaps the handle, returns `InvalidInput = 5`.
 A module that is not operational returns `NotOperational = 1`.

 # Safety

 `key` must be NULL or a live key handle; `out` must be NULL or valid for
 a write of one `uint64_t`.
 */
int oxi_aes_ccm_key_invocations(const OxiAesCcmKey *key, uint64_t *out);

/*
 Free an AES-CCM key handle, zeroizing its key schedule. NULL frees
 nothing. A handle of another mode frees nothing and stays live, to be
 freed by its own mode's `_key_free`.

 # Safety

 `key` must be NULL or a live key handle that no other thread is using.
 An AES-CCM handle is dangling once the call returns.
 */
void oxi_aes_ccm_key_free(OxiAesCcmKey *key);

/*
 AES-CCM authenticated encryption (SP 800-38C §6.1) under a caller's
 nonce, which must be unique under the key.

 Buffers: `nonce`, `nonce_len` bytes, 7 to 13; `aad`, `aad_len` bytes;
 `pt`, `pt_len` bytes; `ct`, `pt_len` writable bytes; `tag`, the key's
 tag length in writable bytes. `nonce`, `aad`, `pt` and `ct` may be NULL
 with a length of 0. A NULL `key` or `tag` returns `NullPointer = 10`. No
 range may overlap a writable range or the handle: an overlap, in-place
 encryption included, returns `InvalidInput = 5`, as do a handle of
 another mode, a NULL pointer with a non-zero length and a length above
 `isize::MAX`. The module's own limit on `aad_len`, 2^64 − 2^16 − 1
 bytes, is above that, so no AAD length has a code of its own. A module
 that is not operational returns `NotOperational = 1`.

 A nonce length outside 7 to 13 then returns `InvalidNonceLength = 24`,
 and a payload the nonce's length field cannot represent
 `InvalidPayloadLength = 26`, neither charging the key's count. Staging
 memory that cannot be had returns `Internal = 255`, and an encryption
 that would take the key's count past 2^61 block-cipher invocations
 `KeyExhausted = 34`. The module state is read again before each output is
 written: when the module has failed, `NotOperational = 1` is returned.
 The ciphertext and tag are written only on success.
 On any failure nothing of them survives in the caller's buffers: a
 ciphertext copied before the tag's copy is refused is zeroed.

 # Safety

 `key` must be NULL or a live key handle, and every non-NULL buffer valid
 for its stated length.
 */
int oxi_aes_ccm_seal(const OxiAesCcmKey *key,
                     const uint8_t *nonce,
                     uintptr_t nonce_len,
                     const uint8_t *aad,
                     uintptr_t aad_len,
                     const uint8_t *pt,
                     uintptr_t pt_len,
                     uint8_t *ct,
                     uint8_t *tag);

/*
 AES-CCM authenticated decryption (SP 800-38C §6.2).

 Buffers: `nonce`, `nonce_len` bytes; `aad`, `aad_len` bytes; `ct`,
 `ct_len` bytes, the ciphertext without its tag; `tag`, the key's tag
 length in bytes; `pt`, `ct_len` writable bytes. `nonce`, `aad`, `ct` and
 `pt` may be NULL with a length of 0. A NULL `key` or `tag` returns
 `NullPointer = 10`. No range may overlap `pt` or the handle: an overlap
 returns `InvalidInput = 5`, as do a handle of another mode, a NULL
 pointer with a non-zero length and a length above `isize::MAX`. A module
 that is not operational returns `NotOperational = 1`.

 Staging memory that cannot be had returns `Internal = 255`, and a
 decryption that would take the key's count past 2^61
 `KeyExhausted = 34`. Every invalid input returns `TagMismatch = 22`: a
 nonce length outside 7 to 13, a payload length the nonce's length field
 cannot represent, and a tag that does not verify. Each is counted as a
 wrong tag over the same lengths is, and does the same block-cipher work.
 The module state is read again after the comparison: when the module has
 failed, `NotOperational = 1` is returned in place of 0 and of 22. The
 tag is verified before any plaintext exists outside the module, and `pt`
 is written only on success.

 # Safety

 `key` must be NULL or a live key handle, and every non-NULL buffer valid
 for its stated length.
 */
int oxi_aes_ccm_open(const OxiAesCcmKey *key,
                     const uint8_t *nonce,
                     uintptr_t nonce_len,
                     const uint8_t *aad,
                     uintptr_t aad_len,
                     const uint8_t *ct,
                     uintptr_t ct_len,
                     const uint8_t *tag,
                     uint8_t *pt);

/*
 Construct an AES-CBC key handle from `key_len` bytes of key material.

 On success the handle is written to `*out`; release it with
 [`oxi_aes_cbc_key_free`]. A NULL `key` or `out` returns
 `NullPointer = 10`, whatever `key_len` is, and an `out` that overlaps
 `key` returns `InvalidInput = 5`. A module that is not operational
 returns `NotOperational = 1`, and a failed allocation `Internal = 255`.
 Then a `key_len` other than 16, 24 or 32 returns `InvalidInput = 5`, and
 a key size the active profile does not permit `AlgorithmRestricted = 6`.
 The module state is read again before the handle is written: when the
 module has failed, the key is zeroized and released and
 `NotOperational = 1` is returned. On any failure `*out` is unchanged.

 # Safety

 `key` must be NULL or valid for reads of `key_len` bytes; `out` must be
 NULL or valid for a write of one pointer.
 */
int oxi_aes_cbc_key_new(const uint8_t *key, uintptr_t key_len, OxiAesCbcKey **out);

/*
 Free an AES-CBC key handle, zeroizing its key schedule. NULL frees
 nothing. A handle of another mode frees nothing and stays live, to be
 freed by its own mode's `_key_free`.

 # Safety

 `key` must be NULL or a live key handle that no other thread is using.
 An AES-CBC handle is dangling once the call returns.
 */
void oxi_aes_cbc_key_free(OxiAesCbcKey *key);

/*
 AES-CBC encryption (SP 800-38A §6.2), confidentiality only.

 Buffers: `iv`, 16 bytes, which must be unpredictable (SP 800-38A
 Appendix C); `in`, `len` bytes, a positive multiple of 16; `out`, `len`
 writable bytes. A NULL `key` or `iv` returns `NullPointer = 10`. No range
 may overlap `out` or the handle: an overlap, in-place encryption
 included, returns `InvalidInput = 5`, as do a handle of another mode and
 a NULL `in` or `out` with a non-zero `len`. A module that is not
 operational returns `NotOperational = 1`.

 A `len` of 0 then returns `InvalidPayloadLength = 26`, and one that is
 not a multiple of 16 `NotBlockAligned = 20`. Staging memory that cannot
 be had returns `Internal = 255`. The module state is read again before
 `out` is written: when the module has failed, `NotOperational = 1` is
 returned. `out` is written only on success.

 # Safety

 `key` must be NULL or a live key handle, and every non-NULL buffer valid
 for its stated length.
 */
int oxi_aes_cbc_encrypt(const OxiAesCbcKey *key,
                        const uint8_t *iv,
                        const uint8_t *in,
                        uintptr_t len,
                        uint8_t *out);

/*
 AES-CBC decryption (SP 800-38A §6.2).

 The buffers and codes of [`oxi_aes_cbc_encrypt`], with `in` the
 ciphertext and `out` the plaintext: `NullPointer = 10` for a NULL `key`
 or `iv`, `InvalidInput = 5`, `NotOperational = 1`,
 `InvalidPayloadLength = 26` for a `len` of 0, `NotBlockAligned = 20` for
 one that is not a multiple of 16, `Internal = 255`, and
 `NotOperational = 1` when the module has failed before `out` is written.

 # Safety

 `key` must be NULL or a live key handle, and every non-NULL buffer valid
 for its stated length.
 */
int oxi_aes_cbc_decrypt(const OxiAesCbcKey *key,
                        const uint8_t *iv,
                        const uint8_t *in,
                        uintptr_t len,
                        uint8_t *out);

/*
 Construct an AES-CTR key handle from `key_len` bytes of key material.

 On success the handle is written to `*out`; release it with
 [`oxi_aes_ctr_key_free`]. A NULL `key` or `out` returns
 `NullPointer = 10`, whatever `key_len` is, and an `out` that overlaps
 `key` returns `InvalidInput = 5`. A module that is not operational
 returns `NotOperational = 1`, and a failed allocation `Internal = 255`.
 Then a `key_len` other than 16, 24 or 32 returns `InvalidInput = 5`, and
 a key size the active profile does not permit `AlgorithmRestricted = 6`.
 The module state is read again before the handle is written: when the
 module has failed, the key is zeroized and released and
 `NotOperational = 1` is returned. On any failure `*out` is unchanged.

 # Safety

 `key` must be NULL or valid for reads of `key_len` bytes; `out` must be
 NULL or valid for a write of one pointer.
 */
int oxi_aes_ctr_key_new(const uint8_t *key, uintptr_t key_len, OxiAesCtrKey **out);

/*
 Free an AES-CTR key handle, zeroizing its key schedule. NULL frees
 nothing. A handle of another mode frees nothing and stays live, to be
 freed by its own mode's `_key_free`.

 # Safety

 `key` must be NULL or a live key handle that no other thread is using.
 An AES-CTR handle is dangling once the call returns.
 */
void oxi_aes_ctr_key_free(OxiAesCtrKey *key);

/*
 AES-CTR (SP 800-38A §6.5): XORs `in` with the keystream from the
 16-byte initial counter block `counter`, which the module increments as
 one 128-bit big-endian integer. Encryption and decryption are the same
 operation.

 Buffers: `counter`, 16 bytes; `in`, `len` bytes, any length; `out`, `len`
 writable bytes. `in` and `out` may be NULL with a `len` of 0. A NULL
 `key` or `counter` returns `NullPointer = 10`. No range may overlap `out`
 or the handle: an overlap, in-place operation included, returns
 `InvalidInput = 5`, as do a handle of another mode and a NULL `in` or
 `out` with a non-zero `len`. A module that is not operational returns
 `NotOperational = 1`, and staging memory that cannot be had
 `Internal = 255`. The module state is read again before `out` is
 written: when the module has failed, `NotOperational = 1` is returned.
 No counter block may repeat under one key (SP 800-38A
 Appendix B); that is the caller's duty. `out` is written only on success.

 # Safety

 `key` must be NULL or a live key handle, and every non-NULL buffer valid
 for its stated length.
 */
int oxi_aes_ctr(const OxiAesCtrKey *key,
                const uint8_t *counter,
                const uint8_t *in,
                uintptr_t len,
                uint8_t *out);

/*
 Construct an AES-XTS key handle (SP 800-38E, IEEE Std 1619) from
 `key_len` bytes of key material, Key1 then Key2, with a data unit length
 of `data_unit_len` bytes, fixed for the key.

 On success the handle is written to `*out`; release it with
 [`oxi_aes_xts_key_free`]. A NULL `key` or `out` returns
 `NullPointer = 10`, whatever `key_len` is, and an `out` that overlaps
 `key` returns `InvalidInput = 5`. A module that is not operational
 returns `NotOperational = 1`, and a failed allocation `Internal = 255`.
 Then a `key_len` other than 32 (XTS-AES-128) or 64 (XTS-AES-256) returns
 `InvalidInput = 5`, a key size the active profile does not permit
 `AlgorithmRestricted = 6`, and a `data_unit_len` outside 16 to
 16,777,216 bytes, or a Key1 equal to Key2, `InvalidInput = 5`. The module
 state is read again before the handle is written: when the module has
 failed, the key is zeroized and released and `NotOperational = 1` is
 returned. On any failure `*out` is unchanged.

 # Safety

 `key` must be NULL or valid for reads of `key_len` bytes; `out` must be
 NULL or valid for a write of one pointer.
 */
int oxi_aes_xts_key_new(const uint8_t *key,
                        uintptr_t key_len,
                        uintptr_t data_unit_len,
                        OxiAesXtsKey **out);

/*
 Free an AES-XTS key handle, zeroizing both key schedules. NULL frees
 nothing. A handle of another mode frees nothing and stays live, to be
 freed by its own mode's `_key_free`.

 # Safety

 `key` must be NULL or a live key handle that no other thread is using.
 An AES-XTS handle is dangling once the call returns.
 */
void oxi_aes_xts_key_free(OxiAesXtsKey *key);

/*
 AES-XTS encryption of one data unit (SP 800-38E, IEEE Std 1619 §5.3),
 for storage confidentiality only: it authenticates nothing.

 Buffers: `data_unit`, 16 bytes, the data unit's number as a
 little-endian integer; `in`, `len` bytes, the data unit; `out`, `len`
 writable bytes. A NULL `key` or `data_unit` returns `NullPointer = 10`.
 No range may overlap `out` or the handle: an overlap, in-place encryption
 included, returns `InvalidInput = 5`, as do a handle of another mode and
 a NULL `in` or `out` with a non-zero `len`. A module that is not
 operational returns `NotOperational = 1`.

 A `len` other than the key's data unit length then returns
 `LengthMismatch = 23`. Staging memory that cannot be had returns
 `Internal = 255`. The module state is read again before `out` is
 written: when the module has failed, `NotOperational = 1` is returned.
 `out` is written only on success.

 # Safety

 `key` must be NULL or a live key handle, and every non-NULL buffer valid
 for its stated length.
 */
int oxi_aes_xts_encrypt(const OxiAesXtsKey *key,
                        const uint8_t *data_unit,
                        const uint8_t *in,
                        uintptr_t len,
                        uint8_t *out);

/*
 AES-XTS decryption of one data unit (SP 800-38E, IEEE Std 1619 §5.4).
 An altered ciphertext decrypts to a different plaintext and no error.

 The buffers and codes of [`oxi_aes_xts_encrypt`], with `in` the
 ciphertext and `out` the plaintext: `NullPointer = 10` for a NULL `key`
 or `data_unit`, `InvalidInput = 5`, `NotOperational = 1`,
 `LengthMismatch = 23` for a `len` other than the key's data unit length,
 `Internal = 255`, and `NotOperational = 1` when the module has failed
 before `out` is written.

 # Safety

 `key` must be NULL or a live key handle, and every non-NULL buffer valid
 for its stated length.
 */
int oxi_aes_xts_decrypt(const OxiAesXtsKey *key,
                        const uint8_t *data_unit,
                        const uint8_t *in,
                        uintptr_t len,
                        uint8_t *out);

/*
 Construct an AES key-wrap key handle from `key_len` bytes of key
 material, for KW and KWP (SP 800-38F) in both the forward and the
 inverse-cipher variants.

 On success the handle is written to `*out`; release it with
 [`oxi_aes_kw_key_free`]. A NULL `key` or `out` returns
 `NullPointer = 10`, whatever `key_len` is, and an `out` that overlaps
 `key` returns `InvalidInput = 5`. A module that is not operational
 returns `NotOperational = 1`, and a failed allocation `Internal = 255`.
 Then a `key_len` other than 16, 24 or 32 returns `InvalidInput = 5`, and
 a key size the active profile does not permit `AlgorithmRestricted = 6`.
 The module state is read again before the handle is written: when the
 module has failed, the key is zeroized and released and
 `NotOperational = 1` is returned. On any failure `*out` is unchanged.

 # Safety

 `key` must be NULL or valid for reads of `key_len` bytes; `out` must be
 NULL or valid for a write of one pointer.
 */
int oxi_aes_kw_key_new(const uint8_t *key, uintptr_t key_len, OxiAesKwKey **out);

/*
 Free an AES key-wrap key handle, zeroizing its key schedule. NULL frees
 nothing. A handle of another mode frees nothing and stays live, to be
 freed by its own mode's `_key_free`.

 # Safety

 `key` must be NULL or a live key handle that no other thread is using.
 An AES key-wrap handle is dangling once the call returns.
 */
void oxi_aes_kw_key_free(OxiAesKwKey *key);

/*
 AES-KW wrap (SP 800-38F §6.2 Algorithm 3, KW-AE).

 Buffers: `pt`, `pt_len` bytes, a multiple of 8 of at least 16 and fewer
 than 2^54 semiblocks; `out`, `pt_len + 8` writable bytes. A NULL `key`
 returns `NullPointer = 10`. No range may overlap `out` or the handle: an
 overlap, in-place wrapping included, returns `InvalidInput = 5`, as do a
 handle of another mode, a NULL `pt` with a non-zero `pt_len` and a NULL
 `out`. A module that is not operational returns `NotOperational = 1`. A
 `pt_len` below 16 or not a multiple of 8 then returns
 `LengthMismatch = 23`, one of 2^54 semiblocks or more
 `InvalidPayloadLength = 26`, and staging memory that cannot be had
 `Internal = 255`. The module state is read again before `out` is
 written: when the module has failed, `NotOperational = 1` is returned.
 `out` is written only on success.

 # Safety

 `key` must be NULL or a live key handle, and every non-NULL buffer valid
 for its stated length.
 */
int oxi_aes_kw_wrap(const OxiAesKwKey *key, const uint8_t *pt, uintptr_t pt_len, uint8_t *out);

/*
 AES-KW unwrap (SP 800-38F §6.2 Algorithm 4, KW-AD).

 Buffers: `ct`, `ct_len` bytes, a multiple of 8 of at least 24; `out`,
 `ct_len - 8` writable bytes. A NULL `key` returns `NullPointer = 10`. No
 range may overlap `out` or the handle: an overlap returns
 `InvalidInput = 5`, as do a handle of another mode and a NULL pointer
 with a non-zero length. A module that is not operational returns
 `NotOperational = 1`. A `ct_len` below 24 or not a multiple of 8 then
 returns `LengthMismatch = 23`, one of more than 2^54 semiblocks
 `InvalidPayloadLength = 26`, staging memory that cannot be had
 `Internal = 255`, and an integrity check value that does not verify
 `TagMismatch = 22`. The module state is read again after the comparison:
 when the module has failed, `NotOperational = 1` is returned in place of
 0 and of 22. On any failure nothing is written to `out`: the unwrapped
 key is copied out only once it has verified.

 # Safety

 `key` must be NULL or a live key handle, and every non-NULL buffer valid
 for its stated length.
 */
int oxi_aes_kw_unwrap(const OxiAesKwKey *key, const uint8_t *ct, uintptr_t ct_len, uint8_t *out);

/*
 AES-KWP wrap (SP 800-38F §6.3 Algorithm 5, KWP-AE).

 Buffers: `pt`, `pt_len` bytes, 1 to 2^32 − 8; `out`, `out_cap` writable
 bytes, at least the wrapped length `((pt_len + 7) / 8) * 8 + 8`;
 `written`, one writable `uintptr_t`, set to the wrapped length on
 success. A NULL `key` or `written` returns `NullPointer = 10`. No range
 may overlap `out`, `written` or the handle: an overlap returns
 `InvalidInput = 5`, as do a handle of another mode and a NULL `pt` or
 `out` with a non-zero length. A module that is not operational returns
 `NotOperational = 1`. A `pt_len` of 0 then returns
 `LengthMismatch = 23`, one above 2^32 − 8 `InvalidPayloadLength = 26`, an
 `out_cap` below the wrapped length `BufferTooSmall = 11`, and staging
 memory that cannot be had `Internal = 255`. The module state is read
 again before each output is written: when the module has failed,
 `NotOperational = 1` is returned. `out` and `written` are written only on
 success. On any failure nothing of them survives in the
 caller's buffers: an `out` copied before the copy of `written` is refused
 is zeroed.

 # Safety

 `key` must be NULL or a live key handle, every non-NULL buffer valid for
 its stated length, and `written` NULL or valid for a write of one
 `uintptr_t`.
 */
int oxi_aes_kwp_wrap(const OxiAesKwKey *key,
                     const uint8_t *pt,
                     uintptr_t pt_len,
                     uint8_t *out,
                     uintptr_t out_cap,
                     uintptr_t *written);

/*
 AES-KWP unwrap (SP 800-38F §6.3 Algorithm 6, KWP-AD).

 Buffers: `ct`, `ct_len` bytes, a multiple of 8 from 16 to 2^32; `out`,
 `out_cap` writable bytes, at least the unwrapped length; `written`, one
 writable `uintptr_t`, set to the unwrapped length on success. A NULL
 `key` or `written` returns `NullPointer = 10`. No range may overlap
 `out`, `written` or the handle: an overlap returns `InvalidInput = 5`, as
 do a handle of another mode and a NULL `ct` or `out` with a non-zero
 length. A module that is not operational returns `NotOperational = 1`. A
 `ct_len` below 16 or not a multiple of 8 then returns
 `LengthMismatch = 23`, and one above 2^32 `InvalidPayloadLength = 26`,
 before any cipher call. Staging memory that cannot be had returns
 `Internal = 255`, an integrity check value or padding that does not
 verify `TagMismatch = 22`, and an `out_cap` below the unwrapped length
 `BufferTooSmall = 11`. `out_cap` is compared with the unwrapped length
 only after verification, so 22 takes precedence over 11. The module
 state is read again after the comparison: when the module has failed,
 `NotOperational = 1` is returned in place of 0, of 22 and of 11. The
 unwrapped key is copied out only once it has verified,
 and on any failure nothing of `out` or `written` survives in the
 caller's buffers: an `out` copied before the copy of `written` is
 refused is zeroed.

 # Safety

 `key` must be NULL or a live key handle, every non-NULL buffer valid for
 its stated length, and `written` NULL or valid for a write of one
 `uintptr_t`.
 */
int oxi_aes_kwp_unwrap(const OxiAesKwKey *key,
                       const uint8_t *ct,
                       uintptr_t ct_len,
                       uint8_t *out,
                       uintptr_t out_cap,
                       uintptr_t *written);

/*
 AES-KW wrap with the inverse cipher as the designated cipher function
 (SP 800-38F §5.1 and §6.2, KW-AE).

 The buffers and codes of [`oxi_aes_kw_wrap`]: `NullPointer = 10` for a
 NULL `key`, `InvalidInput = 5`, `NotOperational = 1`,
 `LengthMismatch = 23`, `InvalidPayloadLength = 26`, `Internal = 255`, and
 `NotOperational = 1` when the module has failed before `out` is written.

 # Safety

 As for [`oxi_aes_kw_wrap`].
 */
int oxi_aes_kw_wrap_inverse(const OxiAesKwKey *key,
                            const uint8_t *pt,
                            uintptr_t pt_len,
                            uint8_t *out);

/*
 AES-KW unwrap with the forward cipher, the inverse of
 [`oxi_aes_kw_wrap_inverse`] (SP 800-38F §5.1 and §6.2, KW-AD).

 The buffers and codes of [`oxi_aes_kw_unwrap`]: `NullPointer = 10` for a
 NULL `key`, `InvalidInput = 5`, `NotOperational = 1`,
 `LengthMismatch = 23`, `InvalidPayloadLength = 26`, `Internal = 255` and
 `TagMismatch = 22`. The module state is read again after the comparison:
 when the module has failed, `NotOperational = 1` is returned in place of
 0 and of 22. On any failure nothing is written to `out`.

 # Safety

 As for [`oxi_aes_kw_unwrap`].
 */
int oxi_aes_kw_unwrap_inverse(const OxiAesKwKey *key,
                              const uint8_t *ct,
                              uintptr_t ct_len,
                              uint8_t *out);

/*
 AES-KWP wrap with the inverse cipher as the designated cipher function
 (SP 800-38F §5.1 and §6.3, KWP-AE).

 The buffers and codes of [`oxi_aes_kwp_wrap`]: `NullPointer = 10` for a
 NULL `key` or `written`, `InvalidInput = 5`, `NotOperational = 1`,
 `LengthMismatch = 23`, `InvalidPayloadLength = 26`,
 `BufferTooSmall = 11`, `Internal = 255`, and `NotOperational = 1` when
 the module has failed before an output is written.

 # Safety

 As for [`oxi_aes_kwp_wrap`].
 */
int oxi_aes_kwp_wrap_inverse(const OxiAesKwKey *key,
                             const uint8_t *pt,
                             uintptr_t pt_len,
                             uint8_t *out,
                             uintptr_t out_cap,
                             uintptr_t *written);

/*
 AES-KWP unwrap with the forward cipher, the inverse of
 [`oxi_aes_kwp_wrap_inverse`] (SP 800-38F §5.1 and §6.3, KWP-AD).

 The buffers and codes of [`oxi_aes_kwp_unwrap`]: `NullPointer = 10` for
 a NULL `key` or `written`, `InvalidInput = 5`, `NotOperational = 1`,
 `LengthMismatch = 23`, `InvalidPayloadLength = 26`, `Internal = 255`,
 `TagMismatch = 22`, and `BufferTooSmall = 11` only once the key has
 verified. The module state is read again after the comparison: when the
 module has failed, `NotOperational = 1` is returned in place of 0, of 22
 and of 11. On any failure nothing of `out` or `written` survives in the
 caller's buffers.

 # Safety

 As for [`oxi_aes_kwp_unwrap`].
 */
int oxi_aes_kwp_unwrap_inverse(const OxiAesKwKey *key,
                               const uint8_t *ct,
                               uintptr_t ct_len,
                               uint8_t *out,
                               uintptr_t out_cap,
                               uintptr_t *written);

/*
 Construct a CMAC key handle (SP 800-38B) from `key_len` bytes of key
 material with a MAC length of `mac_len` bytes, fixed for the key.

 On success the handle is written to `*out`; release it with
 [`oxi_aes_cmac_key_free`]. A NULL `key` or `out` returns
 `NullPointer = 10`, whatever `key_len` is, and an `out` that overlaps
 `key` returns `InvalidInput = 5`. A module that is not operational
 returns `NotOperational = 1`, and a failed allocation `Internal = 255`.
 Then a `key_len` other than 16, 24 or 32 returns `InvalidInput = 5`, a
 key size the active profile does not permit `AlgorithmRestricted = 6`,
 and a `mac_len` outside 8 to 16 `InvalidInput = 5`. The module state is
 read again before the handle is written: when the module has failed, the
 key is zeroized and released and `NotOperational = 1` is returned. On any
 failure `*out` is unchanged. SP 800-38B Appendix B recommends at most
 2^48 messages under one key.

 # Safety

 `key` must be NULL or valid for reads of `key_len` bytes; `out` must be
 NULL or valid for a write of one pointer.
 */
int oxi_aes_cmac_key_new(const uint8_t *key,
                         uintptr_t key_len,
                         uintptr_t mac_len,
                         OxiAesCmacKey **out);

/*
 Free a CMAC key handle, zeroizing its key schedule and subkeys. NULL
 frees nothing. A handle of another mode frees nothing and stays live, to
 be freed by its own mode's `_key_free`.

 # Safety

 `key` must be NULL or a live key handle that no other thread is using.
 A CMAC handle is dangling once the call returns.
 */
void oxi_aes_cmac_key_free(OxiAesCmacKey *key);

/*
 Compute the CMAC (SP 800-38B §6.2) of `msg` into `mac`.

 Buffers: `msg`, `msg_len` bytes, NULL with a length of 0 allowed; `mac`,
 the key's MAC length in writable bytes. A NULL `key` or `mac` returns
 `NullPointer = 10`. No range may overlap `mac` or the handle: an overlap
 returns `InvalidInput = 5`, as do a handle of another mode and a NULL
 `msg` with a non-zero `msg_len`. A module that is not operational returns
 `NotOperational = 1`, and staging memory that cannot be had
 `Internal = 255`. The module state is read again before `mac` is
 written: when the module has failed, `NotOperational = 1` is returned.
 `mac` is written only on success.

 # Safety

 `key` must be NULL or a live key handle, and every non-NULL buffer valid
 for its stated length.
 */
int oxi_aes_cmac(const OxiAesCmacKey *key, const uint8_t *msg, uintptr_t msg_len, uint8_t *mac);

/*
 Verify `mac` as the CMAC of `msg` (SP 800-38B §6.3), comparing every
 byte of the key's MAC length without an early exit.

 Buffers: `msg`, `msg_len` bytes, NULL with a length of 0 allowed; `mac`,
 the key's MAC length in bytes. A NULL `key` or `mac` returns
 `NullPointer = 10`. No range may overlap the handle: an overlap returns
 `InvalidInput = 5`, as do a handle of another mode and a NULL `msg` with
 a non-zero `msg_len`. A module that is not operational returns
 `NotOperational = 1`. A MAC that does not verify returns
 `TagMismatch = 22`. The module state is read again after the comparison:
 when the module has failed, `NotOperational = 1` is returned in place of
 0 and of 22.
 Nothing is written.

 # Safety

 `key` must be NULL or a live key handle, and every non-NULL buffer valid
 for its stated length.
 */
int oxi_aes_cmac_verify(const OxiAesCmacKey *key,
                        const uint8_t *msg,
                        uintptr_t msg_len,
                        const uint8_t *mac);

/*
 Construct a handle that seals the records of one direction of a TLS 1.3
 connection with AES-GCM, from a traffic key of `key_len` bytes, 16 or 32,
 and the 12 bytes of its IV value at `iv` (RFC 8446 §7.3), with a sequence
 number of 0.

 On success the handle is written to `*out`; release it with
 [`oxi_aes_tls13_key_free`]. A NULL `key`, whatever `key_len` is, `iv` or
 `out` returns `NullPointer = 10`. A `key_len` above `SIZE_MAX / 2`, a
 range that runs past the top of the address space, or an `out` that
 overlaps `key` or `iv` returns `InvalidInput = 5`. A module that is not
 operational returns `NotOperational = 1`, and a failed allocation
 `Internal = 255`. Then a `key_len` other than 16 or 32 returns
 `InvalidInput = 5`, and a key size at which the active profile does not
 permit AES-GCM under TLS 1.3 `AlgorithmRestricted = 6`. The module state
 is read again before the handle is written: when the module has failed,
 the key is zeroized and released and `NotOperational = 1` is returned. A
 module that fails after the first check can return that code in place of a
 later one. On any failure `*out` is unchanged.

 The key material must be new, and no seal key may have had it before. The
 documentation of [`OxiAesTls13Key`] states this and what else the calling
 TLS implementation does.

 # Safety

 `key` must be NULL or valid for reads of `key_len` bytes, `iv` NULL or
 valid for reads of 12 bytes, and `out` NULL or valid for a write of one
 pointer.
 */
int oxi_aes_tls13_seal_key_new(const uint8_t *key,
                               uintptr_t key_len,
                               const uint8_t *iv,
                               OxiAesTls13Key **out);

/*
 Construct a handle that opens the records of one direction of a TLS 1.3
 connection, from the peer's traffic key and IV value, as
 [`oxi_aes_tls13_seal_key_new`] does for sealing.

 `skip_bytes` is 0 for every key but that of a server that rejects early
 data and has to skip the client's early records (RFC 8446 §4.2.10). Until
 its first record opens, a key with a `skip_bytes` above 0 tolerates
 records whose tag does not verify: [`oxi_aes_tls13_open`] refuses each as
 it refuses any wrong tag, leaves the sequence number at 0 and adds the
 length of the record's body, the bytes after its 5-byte header, to a
 count. The record that takes the count past `skip_bytes` closes the key.
 The caller derives `skip_bytes` from its `max_early_data_size`. The first
 record that opens ends the tolerance for good. Any other key closes at the
 first tag that does not verify.

 The codes are those of [`oxi_aes_tls13_seal_key_new`], in its order:
 `NullPointer = 10` for a NULL `key`, whatever `key_len` is, `iv` or `out`;
 `InvalidInput = 5` for the other faults of the pointers and `key_len`;
 `NotOperational = 1`; `Internal = 255` for a failed allocation;
 `InvalidInput = 5` for a `key_len` other than 16 or 32;
 `AlgorithmRestricted = 6`; and `NotOperational = 1` for a module that
 fails while the key is built, which can take the place of either of the
 two before it. No `skip_bytes` is refused. On any failure `*out` is
 unchanged.

 # Safety

 As for [`oxi_aes_tls13_seal_key_new`].
 */
int oxi_aes_tls13_open_key_new(const uint8_t *key,
                               uintptr_t key_len,
                               const uint8_t *iv,
                               uint64_t skip_bytes,
                               OxiAesTls13Key **out);

/*
 Seal one TLS 1.3 record (RFC 8446 §5.2): `content_len` bytes of `content`,
 of type `content_type`, and `padding_len` zero bytes, under the key's next
 sequence number.

 Buffers: `content`, `content_len` bytes, which may be NULL with a length
 of 0; `record_out`, `record_cap` writable bytes; `written`, one writable
 `uintptr_t`. The record is `5 + content_len + 1 + padding_len + 16` bytes,
 header and tag included, `record_cap` is at least that, and `*written`
 receives it. Bytes of `record_out` past the record are not written.

 A NULL `k`, `record_out` or `written` returns `NullPointer = 10`. A handle
 of another type, a NULL `content` with a non-zero length, a length above
 `SIZE_MAX / 2`, a range that runs past the top of the address space, or an
 overlap of an output or the handle with any other range, in-place
 operation included, returns `InvalidInput = 5`. A module that is not
 operational returns `NotOperational = 1`.

 A handle built by another process returns `InvalidInput = 5`, one in use
 by another call `Busy = 32`, one built to open `InvalidInput = 5`, and one
 whose key is closed or has sealed 23,726,566 records `KeyExhausted = 34`.
 A `content_type` of 0 then returns `InvalidInput = 5`, content and padding
 that are together over 2^14 bytes `InvalidPayloadLength = 26`, and a
 `record_cap` shorter than the record `BufferTooSmall = 11`. Staging memory
 that cannot be had returns `Internal = 255`. Every refusal so far leaves
 the key as it was.

 The call then takes its sequence number. The module state is read again
 before each output is written: when the module has failed,
 `NotOperational = 1` is returned and the key is closed, so the number is
 not used again. On any failure nothing of the record survives in the
 caller's buffers: a record copied before a later copy is refused is
 zeroed. A module that fails after its first check can also return 1 before
 the number is taken, in place of a later code; the key is then as it was.

 # Safety

 `k` must be NULL or a live key handle, and every non-NULL buffer valid for
 its stated length.
 */
int oxi_aes_tls13_seal(OxiAesTls13Key *k,
                       uint8_t content_type,
                       const uint8_t *content,
                       uintptr_t content_len,
                       uintptr_t padding_len,
                       uint8_t *record_out,
                       uintptr_t record_cap,
                       uintptr_t *written);

/*
 Open one TLS 1.3 record (RFC 8446 §5.2) as the key's next.

 Buffers: `record`, `record_len` bytes, one whole record with its 5-byte
 header; `content_out`, `content_cap` writable bytes; `content_type_out`,
 one writable byte; `written`, one writable `uintptr_t`.

 `content_out` has room for the decrypted body, which is the content, one
 byte of content type and the padding: `record_len - 21` bytes. The caller
 provides that much for every record, since the length of the padding is
 not known until the record is open. On success the content is at the start
 of `content_out`, the rest of the decrypted body's length is zero and the
 bytes past it are not written, `*content_type_out` is the content type,
 and `*written` is the length of the content without its type and padding.

 A NULL `k`, `record`, `content_out`, `content_type_out` or `written`
 returns `NullPointer = 10`, whatever the lengths. A handle of another
 type, a length above `SIZE_MAX / 2`, a range that runs past the top of the
 address space, or an overlap of an output or the handle with any other
 range, in-place operation included, returns `InvalidInput = 5`. A module
 that is not operational returns `NotOperational = 1`.

 A handle built by another process returns `InvalidInput = 5`, one in use
 by another call `Busy = 32`, one built to seal `InvalidInput = 5`, and one
 whose key is closed or has opened 2^64 − 1 records `KeyExhausted = 34`,
 before any byte of the record is read. A length field over 2^14 + 17 then
 returns `InvalidPayloadLength = 26`; a record shorter than its header, or
 whose length field is under 17 or is not `record_len - 5`,
 `LengthMismatch = 23`; and a `content_cap` shorter than the decrypted body
 `BufferTooSmall = 11`. Staging memory that cannot be had returns
 `Internal = 255`. Every refusal so far leaves the key as it was.

 A tag that does not verify returns `TagMismatch = 22` and closes the key,
 unless the key is skipping early data ([`oxi_aes_tls13_open_key_new`]). A
 record that verifies and holds no content type returns `InvalidInput = 5`
 and closes the key. The module state is read again after the record is
 open and before each output is written: when the module has failed,
 `NotOperational = 1` is returned in place of 0 and of either refusal. On
 any failure nothing of the content survives in the caller's buffers: an
 output copied before a later copy is refused is zeroed.

 A module that fails after its first check can also return 1 before the tag
 is checked or while the content is decrypted, in place of a later code; the
 key is then as it was. Once the operation has run, what the record brought
 about stays: the sequence number has advanced, the key is closed, or it may
 skip fewer bytes. The failure is permanent, so no later call shows it.

 # Safety

 `k` must be NULL or a live key handle, and every non-NULL buffer valid for
 its stated length.
 */
int oxi_aes_tls13_open(OxiAesTls13Key *k,
                       const uint8_t *record,
                       uintptr_t record_len,
                       uint8_t *content_out,
                       uintptr_t content_cap,
                       uint8_t *content_type_out,
                       uintptr_t *written);

/*
 Write to `*out` the records the key can still seal or open: 0 when it is
 closed or at its limit.

 A NULL `k` or `out` returns `NullPointer = 10`. A handle of another type,
 or an `out` that overlaps the handle or runs past the top of the address
 space, returns `InvalidInput = 5`. A module that is not operational
 returns `NotOperational = 1`. A handle built by another process returns
 `InvalidInput = 5`, and one in use by another call `Busy = 32`. The module
 state is read again before the count is written: when the module has
 failed, `NotOperational = 1` is returned. On any failure `*out` is
 unchanged.

 # Safety

 `k` must be NULL or a live key handle, and `out` NULL or valid for a write
 of one `uint64_t`.
 */
int oxi_aes_tls13_key_records_left(OxiAesTls13Key *k, uint64_t *out);

/*
 Free a TLS 1.3 record key handle, zeroizing its key schedule and its IV
 value. NULL frees nothing. A handle of a type that [`OxiAesTls13Key`]
 lists frees nothing and stays live, to be freed by its own type's free
 function. No other type is checked for.

 # Safety

 `k` must be NULL or a live key handle that no other thread is using. A
 TLS 1.3 handle is dangling once the call returns.
 */
void oxi_aes_tls13_key_free(OxiAesTls13Key *k);

/*
 Construct a handle that seals the records of one direction of a TLS 1.2
 connection with AES-GCM, from a write key of `key_len` bytes, 16 or 32,
 and its 4-byte salt at `salt`, with a sequence number of 0. `key` is
 `client_write_key` or `server_write_key`, and `salt` is `client_write_IV`
 or `server_write_IV` (RFC 5288 §3).

 On success the handle is written to `*out`; release it with
 [`oxi_aes_tls12_key_free`]. A NULL `key`, whatever `key_len` is, `salt` or
 `out` returns `NullPointer = 10`. A `key_len` above `SIZE_MAX / 2`, a
 range that runs past the top of the address space, or an `out` that
 overlaps `key` or `salt` returns `InvalidInput = 5`. A module that is not
 operational returns `NotOperational = 1`, and a failed allocation
 `Internal = 255`. Then a `key_len` other than 16 or 32 returns
 `InvalidInput = 5`, and a key size at which the active profile does not
 permit AES-GCM under TLS 1.2 `AlgorithmRestricted = 6`. The module state
 is read again before the handle is written: when the module has failed,
 the key is zeroized and released and `NotOperational = 1` is returned. A
 module that fails after the first check can return that code in place of a
 later one. On any failure `*out` is unchanged.

 The key material must be new, and no seal key may have had it before. The
 documentation of [`OxiAesTls12Key`] states this and what else the calling
 TLS implementation does.

 # Safety

 `key` must be NULL or valid for reads of `key_len` bytes, `salt` NULL or
 valid for reads of 4 bytes, and `out` NULL or valid for a write of one
 pointer.
 */
int oxi_aes_tls12_seal_key_new(const uint8_t *key,
                               uintptr_t key_len,
                               const uint8_t *salt,
                               OxiAesTls12Key **out);

/*
 Construct a handle that opens the records of one direction of a TLS 1.2
 connection, from the peer's write key and its salt, as
 [`oxi_aes_tls12_seal_key_new`] does for sealing. The first record whose
 tag does not verify closes the key.

 The codes are those of [`oxi_aes_tls12_seal_key_new`], in its order:
 `NullPointer = 10` for a NULL `key`, whatever `key_len` is, `salt` or
 `out`; `InvalidInput = 5` for the other faults of the pointers and
 `key_len`; `NotOperational = 1`; `Internal = 255` for a failed allocation;
 `InvalidInput = 5` for a `key_len` other than 16 or 32;
 `AlgorithmRestricted = 6`; and `NotOperational = 1` for a module that
 fails while the key is built, which can take the place of either of the
 two before it. On any failure `*out` is unchanged.

 # Safety

 As for [`oxi_aes_tls12_seal_key_new`].
 */
int oxi_aes_tls12_open_key_new(const uint8_t *key,
                               uintptr_t key_len,
                               const uint8_t *salt,
                               OxiAesTls12Key **out);

/*
 Seal one TLS 1.2 record (RFC 5246 §6.2.3.3, RFC 5288 §3): `content_len`
 bytes of `content`, of type `content_type`, which is any byte, under the
 key's next sequence number. That number is written into the record as its
 8 explicit bytes.

 Buffers: `content`, `content_len` bytes, which may be NULL with a length
 of 0; `record_out`, `record_cap` writable bytes; `written`, one writable
 `uintptr_t`. The record is `5 + 8 + content_len + 16` bytes, header and
 tag included, `record_cap` is at least that, and `*written` receives it.
 Bytes of `record_out` past the record are not written.

 A NULL `k`, `record_out` or `written` returns `NullPointer = 10`. A handle
 of another type, a NULL `content` with a non-zero length, a length above
 `SIZE_MAX / 2`, a range that runs past the top of the address space, or an
 overlap of an output or the handle with any other range, in-place
 operation included, returns `InvalidInput = 5`. A module that is not
 operational returns `NotOperational = 1`.

 A handle built by another process returns `InvalidInput = 5`, one in use
 by another call `Busy = 32`, one built to open `InvalidInput = 5`, and one
 whose key is closed or has sealed 23,726,566 records `KeyExhausted = 34`.
 Content over 2^14 bytes then returns `InvalidPayloadLength = 26`, and a
 `record_cap` shorter than the record `BufferTooSmall = 11`. Staging memory
 that cannot be had returns `Internal = 255`. Every refusal so far leaves
 the key as it was.

 The call then takes its sequence number. The module state is read again
 before each output is written: when the module has failed,
 `NotOperational = 1` is returned and the key is closed, so the number is
 not used again. On any failure nothing of the record survives in the
 caller's buffers: a record copied before a later copy is refused is
 zeroed. A module that fails after its first check can also return 1 before
 the number is taken, in place of a later code; the key is then as it was.

 # Safety

 `k` must be NULL or a live key handle, and every non-NULL buffer valid for
 its stated length.
 */
int oxi_aes_tls12_seal(OxiAesTls12Key *k,
                       uint8_t content_type,
                       const uint8_t *content,
                       uintptr_t content_len,
                       uint8_t *record_out,
                       uintptr_t record_cap,
                       uintptr_t *written);

/*
 Open one TLS 1.2 record (RFC 5246 §6.2.3.3, RFC 5288 §3) as the key's
 next. The tag covers the key's own sequence number, so a record that is
 replayed or out of order does not verify, nor does the one after a record
 that was lost.

 Buffers: `record`, `record_len` bytes, one whole record with its 5-byte
 header; `content_out`, `content_cap` writable bytes, at least the length
 of the content, `record_len - 29`; `content_type_out`, one writable byte;
 `written`, one writable `uintptr_t`. On success the content is at the
 start of `content_out` and the bytes past it are not written,
 `*content_type_out` is the type byte of the header, and `*written` is the
 length of the content.

 A NULL `k`, `record`, `content_out`, `content_type_out` or `written`
 returns `NullPointer = 10`, whatever the lengths. A handle of another
 type, a length above `SIZE_MAX / 2`, a range that runs past the top of the
 address space, or an overlap of an output or the handle with any other
 range, in-place operation included, returns `InvalidInput = 5`. A module
 that is not operational returns `NotOperational = 1`.

 A handle built by another process returns `InvalidInput = 5`, one in use
 by another call `Busy = 32`, one built to seal `InvalidInput = 5`, and one
 whose key is closed or has opened 2^64 − 1 records `KeyExhausted = 34`,
 before any byte of the record is read. A length field over 2^14 + 24 then
 returns `InvalidPayloadLength = 26`; a record shorter than its header, or
 whose length field is under 24 or is not `record_len - 5`,
 `LengthMismatch = 23`; and a `content_cap` shorter than the content
 `BufferTooSmall = 11`. Staging memory that cannot be had returns
 `Internal = 255`. Every refusal so far leaves the key as it was.

 A tag that does not verify returns `TagMismatch = 22` and closes the key.
 The module state is read again after the record is open and before each
 output is written: when the module has failed, `NotOperational = 1` is
 returned in place of 0 and of 22. On any failure nothing of the content
 survives in the caller's buffers: an output copied before a later copy is
 refused is zeroed.

 A module that fails after its first check can also return 1 before the tag
 is checked or while the content is decrypted, in place of a later code; the
 key is then as it was. Once the operation has run, what the record brought
 about stays: the sequence number has advanced, or the key is closed. The
 failure is permanent, so no later call shows it.

 # Safety

 `k` must be NULL or a live key handle, and every non-NULL buffer valid for
 its stated length.
 */
int oxi_aes_tls12_open(OxiAesTls12Key *k,
                       const uint8_t *record,
                       uintptr_t record_len,
                       uint8_t *content_out,
                       uintptr_t content_cap,
                       uint8_t *content_type_out,
                       uintptr_t *written);

/*
 Write to `*out` the records the key can still seal or open: 0 when it is
 closed or at its limit.

 A NULL `k` or `out` returns `NullPointer = 10`. A handle of another type,
 or an `out` that overlaps the handle or runs past the top of the address
 space, returns `InvalidInput = 5`. A module that is not operational
 returns `NotOperational = 1`. A handle built by another process returns
 `InvalidInput = 5`, and one in use by another call `Busy = 32`. The module
 state is read again before the count is written: when the module has
 failed, `NotOperational = 1` is returned. On any failure `*out` is
 unchanged.

 # Safety

 `k` must be NULL or a live key handle, and `out` NULL or valid for a write
 of one `uint64_t`.
 */
int oxi_aes_tls12_key_records_left(OxiAesTls12Key *k, uint64_t *out);

/*
 Free a TLS 1.2 record key handle, zeroizing its key schedule and its
 salt. NULL frees nothing. A handle of a type that [`OxiAesTls12Key`]
 lists frees nothing and stays live, to be freed by its own type's free
 function. No other type is checked for.

 # Safety

 `k` must be NULL or a live key handle that no other thread is using. A
 TLS 1.2 handle is dangling once the call returns.
 */
void oxi_aes_tls12_key_free(OxiAesTls12Key *k);

/*
 Deprecated: use `oxi_hmac_drbg_sha256_new_rbg`, which constructs an
 `OxiDrbg` handle for the same DRBG. This function is removed at ABI 5,
 the next ABI number.

 Allocate a new, **uninstantiated** HMAC_DRBG-SHA-256 handle.

 On success, writes a heap-allocated handle pointer through
 `out_handle` and returns `OxiResult::Ok = 0`. The caller owns
 the handle and MUST release it with [`oxi_hmac_drbg_sha256_free`].
 Returns `NullPointer = 10` when `out_handle` is NULL, and
 `Internal = 255` when the allocation fails, leaving `*out_handle`
 unchanged in both cases.

 The newly-allocated handle is uninstantiated — calling
 [`oxi_hmac_drbg_sha256_generate`] or
 [`oxi_hmac_drbg_sha256_reseed_from_module`] before
 [`oxi_hmac_drbg_sha256_instantiate_from_module`] returns
 `OxiResult::Uninstantiated = 8`.

 # Safety

 `out_handle` must be NULL or a valid pointer to a writable
 `*mut OxiHmacDrbgSha256`.
 */
int oxi_hmac_drbg_sha256_new(OxiHmacDrbgSha256 **out_handle);

/*
 Deprecated: use `oxi_drbg_free` on an `OxiDrbg` handle. This function
 is removed at ABI 5, the next ABI number.

 Free an HMAC_DRBG-SHA-256 handle. NULL-safe.

 After this call the caller's pointer is dangling; the caller
 SHOULD set their pointer to NULL to avoid use-after-free. A
 double-free of the same non-NULL pointer is undefined behaviour
 (matches malloc/free semantics — the shim cannot detect it).

 Drop on `oxicrypt_drbg::HmacDrbgSha256` zeroizes the internal
 `(K, V)` state via the workspace-wide `oxicrypt-zeroize`
 volatile-write convention, and every byte of the handle is then zeroized
 before its memory is released; no caller-side scrubbing is required.

 # Safety

 `handle` must be either NULL or a pointer previously returned by
 [`oxi_hmac_drbg_sha256_new`] that has not yet been freed.
 */
void oxi_hmac_drbg_sha256_free(OxiHmacDrbgSha256 *handle);

/*
 Deprecated: use `oxi_drbg_instantiate` on an `OxiDrbg` handle. This
 function is removed at ABI 5, the next ABI number.

 HMAC_DRBG-SHA-256 Instantiate from the module's seed path
 (SP 800-90A §10.1.2.3), with an optional personalization string.

 Zeroizes any earlier instantiation of the handle, draws the entropy
 input and nonce from the module's seed path, builds the state in place
 and records the calling process's id. In a forked child this is the
 call that makes an inherited handle usable again.

 A NULL `handle` returns `OxiResult::NullPointer = 10`.
 `perso` may be NULL when `perso_len` is 0. NULL with a non-zero length,
 a length above `PTRDIFF_MAX`, a range that passes the end of the address
 space or one that overlaps the handle returns
 `OxiResult::InvalidInput = 5`. A module that is not operational then
 returns `OxiResult::NotOperational = 1`, and an active profile that does
 not allow the DRBG `OxiResult::AlgorithmRestricted = 6`.
 A personalization string longer than the DRBG accepts returns `InvalidInput = 5` before any draw, a handle
 inherited across fork included. Every refusal before the draw leaves
 the handle as it was. A failed draw
 returns `OxiResult::Busy = 32` (retry after a pause) or
 `OxiResult::EntropyUnavailable = 33` and leaves the handle
 uninstantiated: generate and reseed return `Uninstantiated = 8` until
 it is instantiated.

 # Safety

 `handle` must be NULL or a live handle from
 [`oxi_hmac_drbg_sha256_new`], not in use by another call. A non-NULL
 `perso` must be valid for reads of `perso_len` bytes.
 */
int oxi_hmac_drbg_sha256_instantiate_from_module(OxiHmacDrbgSha256 *handle,
                                                 const uint8_t *perso,
                                                 uintptr_t perso_len);

/*
 Deprecated: use `oxi_drbg_reseed` on an `OxiDrbg` handle. This function
 is removed at ABI 5, the next ABI number.

 HMAC_DRBG-SHA-256 Reseed from the module's seed path
 (SP 800-90A §10.1.2.4), with optional additional input.

 A NULL `handle` returns `OxiResult::NullPointer = 10`.
 `additional` may be NULL when `additional_len` is 0. NULL with a
 non-zero length, a length above `PTRDIFF_MAX`, a range that passes the
 end of the address space or one that overlaps the handle returns
 `OxiResult::InvalidInput = 5`. A module that is not operational then
 returns `OxiResult::NotOperational = 1`, and an active profile that does
 not allow the DRBG `OxiResult::AlgorithmRestricted = 6`.
 A handle instantiated by another process returns `InvalidInput = 5`. Additional input longer than the DRBG
 accepts returns `InvalidInput = 5` before any draw, on a handle with no
 current instantiation too. Such a handle, new or left by a failed
 [`oxi_hmac_drbg_sha256_instantiate_from_module`], otherwise returns
 `OxiResult::Uninstantiated = 8`. A failed draw returns
 `OxiResult::Busy = 32` or `OxiResult::EntropyUnavailable = 33`.

 # Safety

 `handle` must be NULL or a live handle from
 [`oxi_hmac_drbg_sha256_new`], not in use by another call. A non-NULL
 `additional` must be valid for reads of `additional_len` bytes.
 */
int oxi_hmac_drbg_sha256_reseed_from_module(OxiHmacDrbgSha256 *handle,
                                            const uint8_t *additional,
                                            uintptr_t additional_len);

/*
 Deprecated: use `oxi_drbg_generate` on an `OxiDrbg` handle. This
 function is removed at ABI 5, the next ABI number.

 HMAC_DRBG-SHA-256 Generate (SP 800-90A §10.1.2.5).

 Produces `out_len` pseudorandom bytes into `out`. The DRBG reseeds
 itself from the module's seed path after 2^17 bits of output and when it
 reaches the SP 800-90A reseed interval, so
 `OxiResult::ReseedRequired = 9` never occurs.

 A NULL `handle` returns `OxiResult::NullPointer = 10`, and so does a NULL
 `out`, whatever `out_len`.
 `additional_input` may be NULL when `additional_input_len` is 0; an
 empty additional input is the Null input whatever its pointer. A NULL
 `additional_input` with a non-zero length, a length above `PTRDIFF_MAX`,
 a range that passes the end of the address space, and `out` sharing a
 byte with `additional_input` or either sharing a byte with the handle
 return `OxiResult::InvalidInput = 5`. A module that is not operational
 then returns `OxiResult::NotOperational = 1`, and an active profile that
 does not allow the DRBG `OxiResult::AlgorithmRestricted = 6`.

 Returns `OxiResult::InvalidInput = 5` if the handle was instantiated
 by another process, then if `additional_input_len` exceeds the
 additional input the DRBG accepts from a module reseed, on a handle
 with no current instantiation too. Returns
 `OxiResult::Uninstantiated = 8` for such a handle, new or left by a
 failed [`oxi_hmac_drbg_sha256_instantiate_from_module`], and
 `OxiResult::OutputTooLong = 12` if `out_len` exceeds the SP 800-90A
 Table 2 `max_number_of_bits_per_request` ceiling (`2^19` bits =
 65 536 bytes). A failed draw of the automatic reseed returns
 `OxiResult::Busy = 32` or `OxiResult::EntropyUnavailable = 33`. `out` is
 written only on success.

 # Safety

 `handle` must be NULL or a live handle from
 [`oxi_hmac_drbg_sha256_new`], not in use by another call.
 A non-NULL `out` must be valid for writes of `out_len` bytes, and a
 non-NULL `additional_input` for reads of `additional_input_len` bytes.
 */
int oxi_hmac_drbg_sha256_generate(OxiHmacDrbgSha256 *handle,
                                  const uint8_t *additional_input,
                                  uintptr_t additional_input_len,
                                  uint8_t *out,
                                  uintptr_t out_len);

/*
 Deprecated: use `oxi_hmac_drbg_sha384_new_rbg`, which constructs an
 `OxiDrbg` handle for the same DRBG. This function is removed at ABI 5,
 the next ABI number.

 Allocate a new, uninstantiated HMAC_DRBG-SHA-384 handle. See
 [`oxi_hmac_drbg_sha256_new`] for full contract.

 # Safety

 `out_handle` must be NULL or a valid pointer to a writable
 `*mut OxiHmacDrbgSha384`.
 */
int oxi_hmac_drbg_sha384_new(OxiHmacDrbgSha384 **out_handle);

/*
 Deprecated: use `oxi_drbg_free` on an `OxiDrbg` handle. This function
 is removed at ABI 5, the next ABI number.

 Free an HMAC_DRBG-SHA-384 handle. NULL-safe. See
 [`oxi_hmac_drbg_sha256_free`] for zeroization semantics.

 # Safety

 `handle` must be either NULL or a pointer previously returned by
 [`oxi_hmac_drbg_sha384_new`] that has not yet been freed.
 */
void oxi_hmac_drbg_sha384_free(OxiHmacDrbgSha384 *handle);

/*
 Deprecated: use `oxi_drbg_instantiate` on an `OxiDrbg` handle. This
 function is removed at ABI 5, the next ABI number.

 HMAC_DRBG-SHA-384 Instantiate from the module's seed path
 (SP 800-90A §10.1.2.3). See
 [`oxi_hmac_drbg_sha256_instantiate_from_module`] for the full contract.
 The instantiated security strength is 256 bits (SP 800-57 Part 1).

 # Safety

 `handle` must be NULL or a live handle from
 [`oxi_hmac_drbg_sha384_new`], not in use by another call. A non-NULL
 `perso` must be valid for reads of `perso_len` bytes.
 */
int oxi_hmac_drbg_sha384_instantiate_from_module(OxiHmacDrbgSha384 *handle,
                                                 const uint8_t *perso,
                                                 uintptr_t perso_len);

/*
 Deprecated: use `oxi_drbg_reseed` on an `OxiDrbg` handle. This function
 is removed at ABI 5, the next ABI number.

 HMAC_DRBG-SHA-384 Reseed from the module's seed path
 (SP 800-90A §10.1.2.4). See
 [`oxi_hmac_drbg_sha256_reseed_from_module`] for the full contract.

 # Safety

 `handle` must be NULL or a live handle from
 [`oxi_hmac_drbg_sha384_new`], not in use by another call. A non-NULL
 `additional` must be valid for reads of `additional_len` bytes.
 */
int oxi_hmac_drbg_sha384_reseed_from_module(OxiHmacDrbgSha384 *handle,
                                            const uint8_t *additional,
                                            uintptr_t additional_len);

/*
 Deprecated: use `oxi_drbg_generate` on an `OxiDrbg` handle. This
 function is removed at ABI 5, the next ABI number.

 HMAC_DRBG-SHA-384 Generate (SP 800-90A §10.1.2.5). See
 [`oxi_hmac_drbg_sha256_generate`] for full contract; the
 `out_len` ceiling is the alg-independent
 `max_number_of_bits_per_request` = `2^19` bits = 65 536 bytes.

 # Safety

 `handle` must be NULL or a live handle from
 [`oxi_hmac_drbg_sha384_new`], not in use by another call.
 A non-NULL `out` must be valid for writes of `out_len` bytes, and a
 non-NULL `additional_input` for reads of `additional_input_len` bytes.
 */
int oxi_hmac_drbg_sha384_generate(OxiHmacDrbgSha384 *handle,
                                  const uint8_t *additional_input,
                                  uintptr_t additional_input_len,
                                  uint8_t *out,
                                  uintptr_t out_len);

/*
 Deprecated: use `oxi_hmac_drbg_sha512_new_rbg`, which constructs an
 `OxiDrbg` handle for the same DRBG. This function is removed at ABI 5,
 the next ABI number.

 Allocate a new, uninstantiated HMAC_DRBG-SHA-512 handle. See
 [`oxi_hmac_drbg_sha256_new`] for full contract.

 # Safety

 `out_handle` must be NULL or a valid pointer to a writable
 `*mut OxiHmacDrbgSha512`.
 */
int oxi_hmac_drbg_sha512_new(OxiHmacDrbgSha512 **out_handle);

/*
 Deprecated: use `oxi_drbg_free` on an `OxiDrbg` handle. This function
 is removed at ABI 5, the next ABI number.

 Free an HMAC_DRBG-SHA-512 handle. NULL-safe.

 # Safety

 `handle` must be either NULL or a pointer previously returned by
 [`oxi_hmac_drbg_sha512_new`] that has not yet been freed.
 */
void oxi_hmac_drbg_sha512_free(OxiHmacDrbgSha512 *handle);

/*
 Deprecated: use `oxi_drbg_instantiate` on an `OxiDrbg` handle. This
 function is removed at ABI 5, the next ABI number.

 HMAC_DRBG-SHA-512 Instantiate from the module's seed path
 (SP 800-90A §10.1.2.3). See
 [`oxi_hmac_drbg_sha256_instantiate_from_module`] for the full contract.
 The instantiated security strength is 256 bits, with a wider internal
 `(K, V)` of 64 bytes each.

 # Safety

 `handle` must be NULL or a live handle from
 [`oxi_hmac_drbg_sha512_new`], not in use by another call. A non-NULL
 `perso` must be valid for reads of `perso_len` bytes.
 */
int oxi_hmac_drbg_sha512_instantiate_from_module(OxiHmacDrbgSha512 *handle,
                                                 const uint8_t *perso,
                                                 uintptr_t perso_len);

/*
 Deprecated: use `oxi_drbg_reseed` on an `OxiDrbg` handle. This function
 is removed at ABI 5, the next ABI number.

 HMAC_DRBG-SHA-512 Reseed from the module's seed path
 (SP 800-90A §10.1.2.4). See
 [`oxi_hmac_drbg_sha256_reseed_from_module`] for the full contract.

 # Safety

 `handle` must be NULL or a live handle from
 [`oxi_hmac_drbg_sha512_new`], not in use by another call. A non-NULL
 `additional` must be valid for reads of `additional_len` bytes.
 */
int oxi_hmac_drbg_sha512_reseed_from_module(OxiHmacDrbgSha512 *handle,
                                            const uint8_t *additional,
                                            uintptr_t additional_len);

/*
 Deprecated: use `oxi_drbg_generate` on an `OxiDrbg` handle. This
 function is removed at ABI 5, the next ABI number.

 HMAC_DRBG-SHA-512 Generate (SP 800-90A §10.1.2.5). See
 [`oxi_hmac_drbg_sha256_generate`].

 # Safety

 `handle` must be NULL or a live handle from
 [`oxi_hmac_drbg_sha512_new`], not in use by another call.
 A non-NULL `out` must be valid for writes of `out_len` bytes, and a
 non-NULL `additional_input` for reads of `additional_input_len` bytes.
 */
int oxi_hmac_drbg_sha512_generate(OxiHmacDrbgSha512 *handle,
                                  const uint8_t *additional_input,
                                  uintptr_t additional_input_len,
                                  uint8_t *out,
                                  uintptr_t out_len);

/*
 Deprecated: use `oxi_hash_drbg_sha256_new_rbg`, which constructs an
 `OxiDrbg` handle for the same DRBG. This function is removed at ABI 5,
 the next ABI number.

 Allocate a new, uninstantiated Hash_DRBG-SHA-256 handle. See
 [`oxi_hmac_drbg_sha256_new`] for full contract.

 # Safety

 `out_handle` must be NULL or a valid pointer to a writable
 `*mut OxiHashDrbgSha256`.
 */
int oxi_hash_drbg_sha256_new(OxiHashDrbgSha256 **out_handle);

/*
 Deprecated: use `oxi_drbg_free` on an `OxiDrbg` handle. This function
 is removed at ABI 5, the next ABI number.

 Free a Hash_DRBG-SHA-256 handle. NULL-safe.

 # Safety

 `handle` must be either NULL or a pointer previously returned by
 [`oxi_hash_drbg_sha256_new`] that has not yet been freed.
 */
void oxi_hash_drbg_sha256_free(OxiHashDrbgSha256 *handle);

/*
 Deprecated: use `oxi_drbg_instantiate` on an `OxiDrbg` handle. This
 function is removed at ABI 5, the next ABI number.

 Hash_DRBG-SHA-256 Instantiate from the module's seed path
 (SP 800-90A §10.1.1.2). See
 [`oxi_hmac_drbg_sha256_instantiate_from_module`] for the full contract.

 # Safety

 `handle` must be NULL or a live handle from
 [`oxi_hash_drbg_sha256_new`], not in use by another call. A non-NULL
 `perso` must be valid for reads of `perso_len` bytes.
 */
int oxi_hash_drbg_sha256_instantiate_from_module(OxiHashDrbgSha256 *handle,
                                                 const uint8_t *perso,
                                                 uintptr_t perso_len);

/*
 Deprecated: use `oxi_drbg_reseed` on an `OxiDrbg` handle. This function
 is removed at ABI 5, the next ABI number.

 Hash_DRBG-SHA-256 Reseed from the module's seed path
 (SP 800-90A §10.1.1.3). See
 [`oxi_hmac_drbg_sha256_reseed_from_module`] for the full contract.

 # Safety

 `handle` must be NULL or a live handle from
 [`oxi_hash_drbg_sha256_new`], not in use by another call. A non-NULL
 `additional` must be valid for reads of `additional_len` bytes.
 */
int oxi_hash_drbg_sha256_reseed_from_module(OxiHashDrbgSha256 *handle,
                                            const uint8_t *additional,
                                            uintptr_t additional_len);

/*
 Deprecated: use `oxi_drbg_generate` on an `OxiDrbg` handle. This
 function is removed at ABI 5, the next ABI number.

 Hash_DRBG-SHA-256 Generate (SP 800-90A §10.1.1.4). See
 [`oxi_hmac_drbg_sha256_generate`].

 # Safety

 `handle` must be NULL or a live handle from
 [`oxi_hash_drbg_sha256_new`], not in use by another call.
 A non-NULL `out` must be valid for writes of `out_len` bytes, and a
 non-NULL `additional_input` for reads of `additional_input_len` bytes.
 */
int oxi_hash_drbg_sha256_generate(OxiHashDrbgSha256 *handle,
                                  const uint8_t *additional_input,
                                  uintptr_t additional_input_len,
                                  uint8_t *out,
                                  uintptr_t out_len);

/*
 Deprecated: use `oxi_hash_drbg_sha384_new_rbg`, which constructs an
 `OxiDrbg` handle for the same DRBG. This function is removed at ABI 5,
 the next ABI number.

 Allocate a new, uninstantiated Hash_DRBG-SHA-384 handle. See
 [`oxi_hmac_drbg_sha256_new`] for the full contract.

 # Safety

 `out_handle` must be NULL or a valid pointer to a writable
 `*mut OxiHashDrbgSha384`.
 */
int oxi_hash_drbg_sha384_new(OxiHashDrbgSha384 **out_handle);

/*
 Deprecated: use `oxi_drbg_free` on an `OxiDrbg` handle. This function
 is removed at ABI 5, the next ABI number.

 Free a Hash_DRBG-SHA-384 handle. NULL-safe.

 # Safety

 `handle` must be either NULL or a pointer previously returned by
 [`oxi_hash_drbg_sha384_new`] that has not yet been freed.
 */
void oxi_hash_drbg_sha384_free(OxiHashDrbgSha384 *handle);

/*
 Deprecated: use `oxi_drbg_instantiate` on an `OxiDrbg` handle. This
 function is removed at ABI 5, the next ABI number.

 Hash_DRBG-SHA-384 Instantiate from the module's seed path. The
 instantiated security strength is 256 bits (SP 800-57 Part 1). See
 [`oxi_hmac_drbg_sha256_instantiate_from_module`] for the full contract.

 # Safety

 `handle` must be NULL or a live handle from
 [`oxi_hash_drbg_sha384_new`], not in use by another call. A non-NULL
 `perso` must be valid for reads of `perso_len` bytes.
 */
int oxi_hash_drbg_sha384_instantiate_from_module(OxiHashDrbgSha384 *handle,
                                                 const uint8_t *perso,
                                                 uintptr_t perso_len);

/*
 Deprecated: use `oxi_drbg_reseed` on an `OxiDrbg` handle. This function
 is removed at ABI 5, the next ABI number.

 Hash_DRBG-SHA-384 Reseed from the module's seed path. See
 [`oxi_hmac_drbg_sha256_reseed_from_module`] for the full contract.

 # Safety

 `handle` must be NULL or a live handle from
 [`oxi_hash_drbg_sha384_new`], not in use by another call. A non-NULL
 `additional` must be valid for reads of `additional_len` bytes.
 */
int oxi_hash_drbg_sha384_reseed_from_module(OxiHashDrbgSha384 *handle,
                                            const uint8_t *additional,
                                            uintptr_t additional_len);

/*
 Deprecated: use `oxi_drbg_generate` on an `OxiDrbg` handle. This
 function is removed at ABI 5, the next ABI number.

 Hash_DRBG-SHA-384 Generate. See [`oxi_hmac_drbg_sha256_generate`].

 # Safety

 `handle` must be NULL or a live handle from
 [`oxi_hash_drbg_sha384_new`], not in use by another call.
 A non-NULL `out` must be valid for writes of `out_len` bytes, and a
 non-NULL `additional_input` for reads of `additional_input_len` bytes.
 */
int oxi_hash_drbg_sha384_generate(OxiHashDrbgSha384 *handle,
                                  const uint8_t *additional_input,
                                  uintptr_t additional_input_len,
                                  uint8_t *out,
                                  uintptr_t out_len);

/*
 Deprecated: use `oxi_hash_drbg_sha512_new_rbg`, which constructs an
 `OxiDrbg` handle for the same DRBG. This function is removed at ABI 5,
 the next ABI number.

 Allocate a new, uninstantiated Hash_DRBG-SHA-512 handle. See
 [`oxi_hmac_drbg_sha256_new`] for the full contract.

 # Safety

 `out_handle` must be NULL or a valid pointer to a writable
 `*mut OxiHashDrbgSha512`.
 */
int oxi_hash_drbg_sha512_new(OxiHashDrbgSha512 **out_handle);

/*
 Deprecated: use `oxi_drbg_free` on an `OxiDrbg` handle. This function
 is removed at ABI 5, the next ABI number.

 Free a Hash_DRBG-SHA-512 handle. NULL-safe.

 # Safety

 `handle` must be either NULL or a pointer previously returned by
 [`oxi_hash_drbg_sha512_new`] that has not yet been freed.
 */
void oxi_hash_drbg_sha512_free(OxiHashDrbgSha512 *handle);

/*
 Deprecated: use `oxi_drbg_instantiate` on an `OxiDrbg` handle. This
 function is removed at ABI 5, the next ABI number.

 Hash_DRBG-SHA-512 Instantiate from the module's seed path. The
 instantiated security strength is 256 bits. See
 [`oxi_hmac_drbg_sha256_instantiate_from_module`] for the full contract.

 # Safety

 `handle` must be NULL or a live handle from
 [`oxi_hash_drbg_sha512_new`], not in use by another call. A non-NULL
 `perso` must be valid for reads of `perso_len` bytes.
 */
int oxi_hash_drbg_sha512_instantiate_from_module(OxiHashDrbgSha512 *handle,
                                                 const uint8_t *perso,
                                                 uintptr_t perso_len);

/*
 Deprecated: use `oxi_drbg_reseed` on an `OxiDrbg` handle. This function
 is removed at ABI 5, the next ABI number.

 Hash_DRBG-SHA-512 Reseed from the module's seed path. See
 [`oxi_hmac_drbg_sha256_reseed_from_module`] for the full contract.

 # Safety

 `handle` must be NULL or a live handle from
 [`oxi_hash_drbg_sha512_new`], not in use by another call. A non-NULL
 `additional` must be valid for reads of `additional_len` bytes.
 */
int oxi_hash_drbg_sha512_reseed_from_module(OxiHashDrbgSha512 *handle,
                                            const uint8_t *additional,
                                            uintptr_t additional_len);

/*
 Deprecated: use `oxi_drbg_generate` on an `OxiDrbg` handle. This
 function is removed at ABI 5, the next ABI number.

 Hash_DRBG-SHA-512 Generate. See [`oxi_hmac_drbg_sha256_generate`].

 # Safety

 `handle` must be NULL or a live handle from
 [`oxi_hash_drbg_sha512_new`], not in use by another call.
 A non-NULL `out` must be valid for writes of `out_len` bytes, and a
 non-NULL `additional_input` for reads of `additional_input_len` bytes.
 */
int oxi_hash_drbg_sha512_generate(OxiHashDrbgSha512 *handle,
                                  const uint8_t *additional_input,
                                  uintptr_t additional_input_len,
                                  uint8_t *out,
                                  uintptr_t out_len);

/*
 Deprecated: use `oxi_ctr_drbg_aes128_new_rbg`, which constructs an
 `OxiDrbg` handle for the same DRBG. This function is removed at ABI 5,
 the next ABI number.

 Allocate a new, uninstantiated CTR_DRBG-AES-128 handle. Caller
 must subsequently call
 [`oxi_ctr_drbg_aes128_instantiate_from_module`] before generate /
 reseed becomes operational. See [`oxi_hmac_drbg_sha256_new`] for the
 full contract.

 # Safety

 `out_handle` must be NULL or a valid pointer to a writable
 `*mut OxiCtrDrbgAes128`.
 */
int oxi_ctr_drbg_aes128_new(OxiCtrDrbgAes128 **out_handle);

/*
 Deprecated: use `oxi_drbg_free` on an `OxiDrbg` handle. This function
 is removed at ABI 5, the next ABI number.

 Free a CTR_DRBG-AES-128 handle. NULL-safe. Drop on
 `oxicrypt_drbg::CtrDrbgAes128` zeroizes the internal `(Key, V)` state and
 the output count via `oxicrypt-zeroize`, and every byte of the handle is
 then zeroized before its memory is released.

 # Safety

 `handle` must be either NULL or a pointer previously returned by
 [`oxi_ctr_drbg_aes128_new`] that has not yet been freed.
 */
void oxi_ctr_drbg_aes128_free(OxiCtrDrbgAes128 *handle);

/*
 Deprecated: use `oxi_drbg_instantiate` on an `OxiDrbg` handle. This
 function is removed at ABI 5, the next ABI number.

 CTR_DRBG-AES-128 Instantiate from the module's seed path, through the
 derivation function (SP 800-90A §10.2.1.3.2). The instantiated security
 strength is 128 bits. See
 [`oxi_hmac_drbg_sha256_instantiate_from_module`] for the full contract.

 # Safety

 `handle` must be NULL or a live handle from
 [`oxi_ctr_drbg_aes128_new`], not in use by another call. A non-NULL
 `perso` must be valid for reads of `perso_len` bytes.
 */
int oxi_ctr_drbg_aes128_instantiate_from_module(OxiCtrDrbgAes128 *handle,
                                                const uint8_t *perso,
                                                uintptr_t perso_len);

/*
 Deprecated: use `oxi_drbg_reseed` on an `OxiDrbg` handle. This function
 is removed at ABI 5, the next ABI number.

 CTR_DRBG-AES-128 Reseed from the module's seed path, through the
 derivation function (SP 800-90A §10.2.1.4.2). See
 [`oxi_hmac_drbg_sha256_reseed_from_module`] for the full contract.

 # Safety

 `handle` must be NULL or a live handle from
 [`oxi_ctr_drbg_aes128_new`], not in use by another call. A non-NULL
 `additional` must be valid for reads of `additional_len` bytes.
 */
int oxi_ctr_drbg_aes128_reseed_from_module(OxiCtrDrbgAes128 *handle,
                                           const uint8_t *additional,
                                           uintptr_t additional_len);

/*
 Deprecated: use `oxi_drbg_generate` on an `OxiDrbg` handle. This
 function is removed at ABI 5, the next ABI number.

 CTR_DRBG-AES-128 Generate, **df** variant (SP 800-90A
 §10.2.1.5.2). `additional_input` is passed through
 `Block_Cipher_df` before being mixed in, and is bounded by the
 additional input the DRBG accepts from a module reseed; longer
 returns `OxiResult::InvalidInput = 5`. NULL+0 is the no-AI call;
 NULL with non-zero length returns `OxiResult::InvalidInput = 5`.
 `out_len` is bounded by `2^16` bytes. See
 [`oxi_hmac_drbg_sha256_generate`] for the rest of the contract.

 # Safety

 `handle` must be NULL or a live handle from
 [`oxi_ctr_drbg_aes128_new`], not in use by another call. A
 non-NULL `out` must be valid for writes of `out_len` bytes, and a
 non-NULL `additional_input` for reads of `additional_input_len` bytes.
 */
int oxi_ctr_drbg_aes128_generate_df(OxiCtrDrbgAes128 *handle,
                                    const uint8_t *additional_input,
                                    uintptr_t additional_input_len,
                                    uint8_t *out,
                                    uintptr_t out_len);

/*
 Deprecated: use `oxi_ctr_drbg_aes192_new_rbg`, which constructs an
 `OxiDrbg` handle for the same DRBG. This function is removed at ABI 5,
 the next ABI number.

 Allocate a new, uninstantiated CTR_DRBG-AES-192 handle. See
 [`oxi_ctr_drbg_aes128_new`].

 # Safety

 `out_handle` must be NULL or a valid pointer to a writable
 `*mut OxiCtrDrbgAes192`.
 */
int oxi_ctr_drbg_aes192_new(OxiCtrDrbgAes192 **out_handle);

/*
 Deprecated: use `oxi_drbg_free` on an `OxiDrbg` handle. This function
 is removed at ABI 5, the next ABI number.

 Free a CTR_DRBG-AES-192 handle. NULL-safe.

 # Safety

 `handle` must be either NULL or a pointer previously returned by
 [`oxi_ctr_drbg_aes192_new`] that has not yet been freed.
 */
void oxi_ctr_drbg_aes192_free(OxiCtrDrbgAes192 *handle);

/*
 Deprecated: use `oxi_drbg_instantiate` on an `OxiDrbg` handle. This
 function is removed at ABI 5, the next ABI number.

 CTR_DRBG-AES-192 Instantiate from the module's seed path, through the
 derivation function. The instantiated security strength is 192 bits.
 See [`oxi_hmac_drbg_sha256_instantiate_from_module`] for the full
 contract.

 # Safety

 `handle` must be NULL or a live handle from
 [`oxi_ctr_drbg_aes192_new`], not in use by another call. A non-NULL
 `perso` must be valid for reads of `perso_len` bytes.
 */
int oxi_ctr_drbg_aes192_instantiate_from_module(OxiCtrDrbgAes192 *handle,
                                                const uint8_t *perso,
                                                uintptr_t perso_len);

/*
 Deprecated: use `oxi_drbg_reseed` on an `OxiDrbg` handle. This function
 is removed at ABI 5, the next ABI number.

 CTR_DRBG-AES-192 Reseed from the module's seed path, through the
 derivation function. See [`oxi_hmac_drbg_sha256_reseed_from_module`]
 for the full contract.

 # Safety

 `handle` must be NULL or a live handle from
 [`oxi_ctr_drbg_aes192_new`], not in use by another call. A non-NULL
 `additional` must be valid for reads of `additional_len` bytes.
 */
int oxi_ctr_drbg_aes192_reseed_from_module(OxiCtrDrbgAes192 *handle,
                                           const uint8_t *additional,
                                           uintptr_t additional_len);

/*
 Deprecated: use `oxi_drbg_generate` on an `OxiDrbg` handle. This
 function is removed at ABI 5, the next ABI number.

 CTR_DRBG-AES-192 Generate, df. See [`oxi_ctr_drbg_aes128_generate_df`].

 # Safety

 `handle` must be NULL or a live handle from
 [`oxi_ctr_drbg_aes192_new`], not in use by another call. A
 non-NULL `out` must be valid for writes of `out_len` bytes, and a
 non-NULL `additional_input` for reads of `additional_input_len` bytes.
 */
int oxi_ctr_drbg_aes192_generate_df(OxiCtrDrbgAes192 *handle,
                                    const uint8_t *additional_input,
                                    uintptr_t additional_input_len,
                                    uint8_t *out,
                                    uintptr_t out_len);

/*
 Deprecated: use `oxi_ctr_drbg_aes256_new_rbg`, which constructs an
 `OxiDrbg` handle for the same DRBG. This function is removed at ABI 5,
 the next ABI number.

 Allocate a new, uninstantiated CTR_DRBG-AES-256 handle. See
 [`oxi_hmac_drbg_sha256_new`] for the full contract.

 # Safety

 `out_handle` must be NULL or a valid pointer to a writable
 `*mut OxiCtrDrbgAes256`.
 */
int oxi_ctr_drbg_aes256_new(OxiCtrDrbgAes256 **out_handle);

/*
 Deprecated: use `oxi_drbg_free` on an `OxiDrbg` handle. This function
 is removed at ABI 5, the next ABI number.

 Free a CTR_DRBG-AES-256 handle. NULL-safe.

 # Safety

 `handle` must be either NULL or a pointer previously returned by
 [`oxi_ctr_drbg_aes256_new`] that has not yet been freed.
 */
void oxi_ctr_drbg_aes256_free(OxiCtrDrbgAes256 *handle);

/*
 Deprecated: use `oxi_drbg_instantiate` on an `OxiDrbg` handle. This
 function is removed at ABI 5, the next ABI number.

 CTR_DRBG-AES-256 Instantiate from the module's seed path, through the
 derivation function. The instantiated security strength is 256 bits.
 See [`oxi_hmac_drbg_sha256_instantiate_from_module`] for the full
 contract.

 # Safety

 `handle` must be NULL or a live handle from
 [`oxi_ctr_drbg_aes256_new`], not in use by another call. A non-NULL
 `perso` must be valid for reads of `perso_len` bytes.
 */
int oxi_ctr_drbg_aes256_instantiate_from_module(OxiCtrDrbgAes256 *handle,
                                                const uint8_t *perso,
                                                uintptr_t perso_len);

/*
 Deprecated: use `oxi_drbg_reseed` on an `OxiDrbg` handle. This function
 is removed at ABI 5, the next ABI number.

 CTR_DRBG-AES-256 Reseed from the module's seed path, through the
 derivation function. See [`oxi_hmac_drbg_sha256_reseed_from_module`]
 for the full contract.

 # Safety

 `handle` must be NULL or a live handle from
 [`oxi_ctr_drbg_aes256_new`], not in use by another call. A non-NULL
 `additional` must be valid for reads of `additional_len` bytes.
 */
int oxi_ctr_drbg_aes256_reseed_from_module(OxiCtrDrbgAes256 *handle,
                                           const uint8_t *additional,
                                           uintptr_t additional_len);

/*
 Deprecated: use `oxi_drbg_generate` on an `OxiDrbg` handle. This
 function is removed at ABI 5, the next ABI number.

 CTR_DRBG-AES-256 Generate, df. See [`oxi_ctr_drbg_aes128_generate_df`].

 # Safety

 `handle` must be NULL or a live handle from
 [`oxi_ctr_drbg_aes256_new`], not in use by another call. A
 non-NULL `out` must be valid for writes of `out_len` bytes, and a
 non-NULL `additional_input` for reads of `additional_input_len` bytes.
 */
int oxi_ctr_drbg_aes256_generate_df(OxiCtrDrbgAes256 *handle,
                                    const uint8_t *additional_input,
                                    uintptr_t additional_input_len,
                                    uint8_t *out,
                                    uintptr_t out_len);

/*
 Generate a P-256 key pair for one key agreement (SP 800-56A Rev. 3
 §5.6.1.2.2), from an instantiated DRBG handle.

 On success, writes the public key `0x04 || X || Y`, 65 bytes, to
 `public_key_out` and the private key's handle to `*out`. The key is
 consumed by [`oxi_ecdh_p256_private_key_shared_secret`] or released with
 [`oxi_ecdh_p256_private_key_free`]. The public key passed full validation
 and the pair a pairwise consistency test (FIPS 140-3 IG 10.3.A).

 Returns the first of, in this order:
 - `NullPointer = 10`: a pointer is NULL.
 - `InvalidInput = 5`: a range runs past the end of the address space, or
   two of the DRBG handle, the 65 bytes and `*out` overlap.
 - `NotOperational = 1`: the module is not operational.
 - `Internal = 255`: no memory for the handle.
 - `AlgorithmRestricted = 6`: the active profile does not admit ECDH on
   P-256, or does not admit the DRBG.
 - `InvalidInput = 5`: the DRBG handle is inherited from another process.
 - `Busy = 32`: the DRBG handle is in use.
 - `Uninstantiated = 8`: the DRBG has no current instantiation.
   `Busy = 32`: its reseed finds the entropy source busy. The module stays
   operational. `EntropyUnavailable = 33`: its reseed fails. The module is
   in its error state.
 - `RbgOutputRejected = 35`: the sampler rejected 64 draws.
 - `ConditionalTestFailed = 3`: the new pair failed its validation or its
   pairwise consistency test. The module is in its error state.
 - `NotOperational = 1`: the module failed during the call.
 - `Ok = 0`.

 On an error the pair is wiped and `*out` is not written.
 `public_key_out` is not written either, unless the module failed after
 that write, which zeroes it.

 # Safety

 `drbg` must be NULL or a live handle from a `_new_rbg` function,
 `public_key_out` NULL or valid for writes of 65 bytes, and `out` NULL or
 valid for a write of one pointer.
 */
int oxi_ecdh_p256_private_key_new_generate_rbg(OxiDrbg *drbg,
                                               uint8_t *public_key_out,
                                               OxiEcdhP256PrivateKey **out);

/*
 Compute the P-256 shared secret `Z` (SP 800-56A Rev. 3 §5.7.1.2) from the
 private key at `*key` and the peer's public key, and destroy the key.

 `peer_public_key` is `0x04 || X || Y`, 65 bytes, and undergoes full
 validation (SP 800-56A Rev. 3 §5.6.2.3.3). On success, writes `Z`, the
 32-byte big-endian x-coordinate, to `shared_secret_out`.

 Before any other use of `Z`, the caller MUST derive keys from it with a
 key-derivation method SP 800-56C Rev. 2 approves, such as
 `oxi_hkdf_sha256` or the TLS key-derivation functions, and then zeroize
 it.

 Returns the first of, in this order:
 - `NullPointer = 10`: `key` or `*key` is NULL.
 - `InvalidInput = 5`: `*key` is a handle of another type. It is left
   alone, and `*key` keeps it.

 From here on the key is the call's: whatever it returns, the handle is
 wiped and freed and `*key` is NULL.
 - `NullPointer = 10`: another pointer is NULL.
 - `InvalidInput = 5`: a range runs past the end of the address space, or
   one of `*key`, the handle and the 32 bytes overlaps another range.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit ECDH on
   P-256.
 - `NotOperational = 1`: the module failed during the call, whatever the
   answer was.
 - `InvalidInput = 5`: the peer's public key fails validation, or the
   shared point is the identity.
 - `Ok = 0`.

 On an error `shared_secret_out` is not written, but if it overlaps `*key`
 or the handle, the bytes it shares with them change when `*key` becomes
 NULL and the handle is wiped and freed.

 # Safety

 `key` must be NULL or valid and aligned for a read and a write of one
 pointer. `*key` must be NULL or a live ECDH, AES key, hash, HMAC or SHAKE
 handle that no other thread is using. `peer_public_key` must be NULL or
 valid for reads of 65 bytes, and `shared_secret_out` NULL or valid for
 writes of 32 bytes.
 */
int oxi_ecdh_p256_private_key_shared_secret(OxiEcdhP256PrivateKey **key,
                                            const uint8_t *peer_public_key,
                                            uint8_t *shared_secret_out);

/*
 Free a P-256 private key that was not used. NULL is a no-op.

 Every byte of the handle is zeroized before its memory is released. A
 handle of another type is not freed and stays live.

 # Safety

 `key` must be NULL or a live ECDH, AES key, hash, HMAC or SHAKE handle
 that no other thread is using.
 */
void oxi_ecdh_p256_private_key_free(OxiEcdhP256PrivateKey *key);

/*
 Generate a P-384 key pair for one key agreement (SP 800-56A Rev. 3
 §5.6.1.2.2), from an instantiated DRBG handle.

 On success, writes the public key `0x04 || X || Y`, 97 bytes, to
 `public_key_out` and the private key's handle to `*out`. The key is
 consumed by [`oxi_ecdh_p384_private_key_shared_secret`] or released with
 [`oxi_ecdh_p384_private_key_free`]. The public key passed full validation
 and the pair a pairwise consistency test (FIPS 140-3 IG 10.3.A).

 Returns the codes of [`oxi_ecdh_p256_private_key_new_generate_rbg`] in
 the same order, with P-384 as the curve and 97 as the length, and
 `RbgTooWeak = 31` after the check that the DRBG handle is not in use: the
 DRBG has less than 192 bits of security strength.

 On an error the pair is wiped and `*out` is not written.
 `public_key_out` is not written either, unless the module failed after
 that write, which zeroes it.

 # Safety

 `drbg` must be NULL or a live handle from a `_new_rbg` function,
 `public_key_out` NULL or valid for writes of 97 bytes, and `out` NULL or
 valid for a write of one pointer.
 */
int oxi_ecdh_p384_private_key_new_generate_rbg(OxiDrbg *drbg,
                                               uint8_t *public_key_out,
                                               OxiEcdhP384PrivateKey **out);

/*
 Compute the P-384 shared secret `Z` (SP 800-56A Rev. 3 §5.7.1.2) from the
 private key at `*key` and the peer's public key, and destroy the key.

 `peer_public_key` is `0x04 || X || Y`, 97 bytes, and undergoes full
 validation (SP 800-56A Rev. 3 §5.6.2.3.3). On success, writes `Z`, the
 48-byte big-endian x-coordinate, to `shared_secret_out`.

 Before any other use of `Z`, the caller MUST derive keys from it with a
 key-derivation method SP 800-56C Rev. 2 approves, such as
 `oxi_hkdf_sha384` or the TLS key-derivation functions, and then zeroize
 it.

 Returns the codes of [`oxi_ecdh_p256_private_key_shared_secret`] in the
 same order, with P-384 as the curve and 97 and 48 as the lengths. Once
 `*key` is found to be a P-384 ECDH key, whatever the call returns, the
 handle is wiped and freed and `*key` is NULL. On an error
 `shared_secret_out` is not written, but if it overlaps `*key` or the
 handle, the bytes it shares with them change when `*key` becomes NULL and
 the handle is wiped and freed.

 # Safety

 `key` must be NULL or valid and aligned for a read and a write of one
 pointer. `*key` must be NULL or a live ECDH, AES key, hash, HMAC or SHAKE
 handle that no other thread is using. `peer_public_key` must be NULL or
 valid for reads of 97 bytes, and `shared_secret_out` NULL or valid for
 writes of 48 bytes.
 */
int oxi_ecdh_p384_private_key_shared_secret(OxiEcdhP384PrivateKey **key,
                                            const uint8_t *peer_public_key,
                                            uint8_t *shared_secret_out);

/*
 Free a P-384 private key that was not used. NULL is a no-op.

 Every byte of the handle is zeroized before its memory is released. A
 handle of another type is not freed and stays live.

 # Safety

 `key` must be NULL or a live ECDH, AES key, hash, HMAC or SHAKE handle
 that no other thread is using.
 */
void oxi_ecdh_p384_private_key_free(OxiEcdhP384PrivateKey *key);

/*
 Compute the SHA-224 digest of `data_len` bytes at `data_ptr` (FIPS 180-4
 §6.3).

 Gated on the service `SHA-224`, refused whenever the module is not
 operational, the error state included.

 Buffers: `data_ptr`, `data_len` readable bytes, NULL only with a length
 of 0; `out`, 28 writable bytes.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - `NullPointer = 10`: `out` is NULL.
 - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`;
   `data_len` exceeds `SIZE_MAX / 2`; a buffer runs past the end of the
   address space; or `out` shares a byte with the data.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `NotOperational = 1`: the module leaves the operational state before
   the message is absorbed.
 - `InvalidInput = 5`: the message is longer than 2^61 − 1 bytes.
 - `NotOperational = 1`: the module leaves the operational state before
   the digest is copied.

 A refusal leaves `out` untouched.

 # Safety

 Each non-NULL pointer must be valid for the length `Buffers` states.
 */
int oxi_sha224(const uint8_t *data_ptr, uintptr_t data_len, uint8_t *out);

/*
 Compute the SHA-256 digest of `data_len` bytes at `data_ptr` (FIPS 180-4
 §6.2).

 Gated on the service `SHA-256`, refused whenever the module is not
 operational, the error state included.

 Buffers: `data_ptr`, `data_len` readable bytes, NULL only with a length
 of 0; `out`, 32 writable bytes.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - `NullPointer = 10`: `out` is NULL.
 - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`;
   `data_len` exceeds `SIZE_MAX / 2`; a buffer runs past the end of the
   address space; or `out` shares a byte with the data.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `NotOperational = 1`: the module leaves the operational state before
   the message is absorbed.
 - `InvalidInput = 5`: the message is longer than 2^61 − 1 bytes.
 - `NotOperational = 1`: the module leaves the operational state before
   the digest is copied.

 A refusal leaves `out` untouched.

 # Safety

 Each non-NULL pointer must be valid for the length `Buffers` states.
 */
int oxi_sha256(const uint8_t *data_ptr, uintptr_t data_len, uint8_t *out);

/*
 Compute the SHA-384 digest of `data_len` bytes at `data_ptr` (FIPS 180-4
 §6.5).

 Gated on the service `SHA-384`, refused whenever the module is not
 operational, the error state included. Every profile admits it.

 Buffers: `data_ptr`, `data_len` readable bytes, NULL only with a length
 of 0; `out`, 48 writable bytes.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - `NullPointer = 10`: `out` is NULL.
 - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`;
   `data_len` exceeds `SIZE_MAX / 2`; a buffer runs past the end of the
   address space; or `out` shares a byte with the data.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `NotOperational = 1`: the module leaves the operational state before
   the digest is copied.

 A refusal leaves `out` untouched.

 # Safety

 Each non-NULL pointer must be valid for the length `Buffers` states.
 */
int oxi_sha384(const uint8_t *data_ptr, uintptr_t data_len, uint8_t *out);

/*
 Compute the SHA-512 digest of `data_len` bytes at `data_ptr` (FIPS 180-4
 §6.4).

 Gated on the service `SHA-512`, refused whenever the module is not
 operational, the error state included.

 Buffers: `data_ptr`, `data_len` readable bytes, NULL only with a length
 of 0; `out`, 64 writable bytes.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - `NullPointer = 10`: `out` is NULL.
 - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`;
   `data_len` exceeds `SIZE_MAX / 2`; a buffer runs past the end of the
   address space; or `out` shares a byte with the data.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `NotOperational = 1`: the module leaves the operational state before
   the digest is copied.

 A refusal leaves `out` untouched.

 # Safety

 Each non-NULL pointer must be valid for the length `Buffers` states.
 */
int oxi_sha512(const uint8_t *data_ptr, uintptr_t data_len, uint8_t *out);

/*
 Compute the SHA-512/224 digest of `data_len` bytes at `data_ptr` (FIPS
 180-4 §6.6).

 Gated on the service `SHA-512/224`, refused whenever the module is not
 operational, the error state included.

 Buffers: `data_ptr`, `data_len` readable bytes, NULL only with a length
 of 0; `out`, 28 writable bytes.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - `NullPointer = 10`: `out` is NULL.
 - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`;
   `data_len` exceeds `SIZE_MAX / 2`; a buffer runs past the end of the
   address space; or `out` shares a byte with the data.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `NotOperational = 1`: the module leaves the operational state before
   the digest is copied.

 A refusal leaves `out` untouched.

 # Safety

 Each non-NULL pointer must be valid for the length `Buffers` states.
 */
int oxi_sha512_224(const uint8_t *data_ptr, uintptr_t data_len, uint8_t *out);

/*
 Compute the SHA-512/256 digest of `data_len` bytes at `data_ptr` (FIPS
 180-4 §6.7).

 Gated on the service `SHA-512/256`, refused whenever the module is not
 operational, the error state included.

 Buffers: `data_ptr`, `data_len` readable bytes, NULL only with a length
 of 0; `out`, 32 writable bytes.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - `NullPointer = 10`: `out` is NULL.
 - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`;
   `data_len` exceeds `SIZE_MAX / 2`; a buffer runs past the end of the
   address space; or `out` shares a byte with the data.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `NotOperational = 1`: the module leaves the operational state before
   the digest is copied.

 A refusal leaves `out` untouched.

 # Safety

 Each non-NULL pointer must be valid for the length `Buffers` states.
 */
int oxi_sha512_256(const uint8_t *data_ptr, uintptr_t data_len, uint8_t *out);

/*
 Compute the SHA3-224 digest of `data_len` bytes at `data_ptr` (FIPS 202
 §6.1).

 Gated on the service `SHA3-224`, refused whenever the module is not
 operational, the error state included.

 Buffers: `data_ptr`, `data_len` readable bytes, NULL only with a length
 of 0; `out`, 28 writable bytes.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - `NullPointer = 10`: `out` is NULL.
 - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`;
   `data_len` exceeds `SIZE_MAX / 2`; a buffer runs past the end of the
   address space; or `out` shares a byte with the data.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `NotOperational = 1`: the module leaves the operational state before
   the digest is copied.

 A refusal leaves `out` untouched.

 # Safety

 Each non-NULL pointer must be valid for the length `Buffers` states.
 */
int oxi_sha3_224(const uint8_t *data_ptr, uintptr_t data_len, uint8_t *out);

/*
 Compute the SHA3-256 digest of `data_len` bytes at `data_ptr` (FIPS 202
 §6.1).

 Gated on the service `SHA3-256`, refused whenever the module is not
 operational, the error state included.

 Buffers: `data_ptr`, `data_len` readable bytes, NULL only with a length
 of 0; `out`, 32 writable bytes.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - `NullPointer = 10`: `out` is NULL.
 - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`;
   `data_len` exceeds `SIZE_MAX / 2`; a buffer runs past the end of the
   address space; or `out` shares a byte with the data.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `NotOperational = 1`: the module leaves the operational state before
   the digest is copied.

 A refusal leaves `out` untouched.

 # Safety

 Each non-NULL pointer must be valid for the length `Buffers` states.
 */
int oxi_sha3_256(const uint8_t *data_ptr, uintptr_t data_len, uint8_t *out);

/*
 Compute the SHA3-384 digest of `data_len` bytes at `data_ptr` (FIPS 202
 §6.1).

 Gated on the service `SHA3-384`, refused whenever the module is not
 operational, the error state included.

 Buffers: `data_ptr`, `data_len` readable bytes, NULL only with a length
 of 0; `out`, 48 writable bytes.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - `NullPointer = 10`: `out` is NULL.
 - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`;
   `data_len` exceeds `SIZE_MAX / 2`; a buffer runs past the end of the
   address space; or `out` shares a byte with the data.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `NotOperational = 1`: the module leaves the operational state before
   the digest is copied.

 A refusal leaves `out` untouched.

 # Safety

 Each non-NULL pointer must be valid for the length `Buffers` states.
 */
int oxi_sha3_384(const uint8_t *data_ptr, uintptr_t data_len, uint8_t *out);

/*
 Compute the SHA3-512 digest of `data_len` bytes at `data_ptr` (FIPS 202
 §6.1).

 Gated on the service `SHA3-512`, refused whenever the module is not
 operational, the error state included.

 Buffers: `data_ptr`, `data_len` readable bytes, NULL only with a length
 of 0; `out`, 64 writable bytes.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - `NullPointer = 10`: `out` is NULL.
 - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`;
   `data_len` exceeds `SIZE_MAX / 2`; a buffer runs past the end of the
   address space; or `out` shares a byte with the data.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `NotOperational = 1`: the module leaves the operational state before
   the digest is copied.

 A refusal leaves `out` untouched.

 # Safety

 Each non-NULL pointer must be valid for the length `Buffers` states.
 */
int oxi_sha3_512(const uint8_t *data_ptr, uintptr_t data_len, uint8_t *out);

/*
 Compute HMAC-SHA-256 over `data_len` bytes at `data_ptr` (FIPS 198-1 §4).

 Gated on the service `HMAC-SHA-256`, refused whenever the module is not
 operational, the error state included.

 Buffers: `key_ptr`, `key_len` readable bytes, 14 to 65,536; `data_ptr`,
 `data_len` readable bytes, NULL only with a length of 0; `out`, 32
 writable bytes.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - `NullPointer = 10`: `key_ptr` or `out` is NULL, whatever `key_len` is.
 - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`; a
   length exceeds `SIZE_MAX / 2`; a buffer runs past the end of the
   address space; or `out` shares a byte with the key or the data.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `NotOperational = 1`: the module leaves the operational state before
   the key is set or the message is absorbed.
 - `InvalidInput = 5`: `key_len` is under 14 or over 65,536, or the
   message is longer than 2^61 − 65 bytes.
 - `NotOperational = 1`: the module leaves the operational state before
   the MAC is copied.

 A refusal leaves `out` untouched.

 # Safety

 Each non-NULL pointer must be valid for the length `Buffers` states.
 */
int oxi_hmac_sha256(const uint8_t *key_ptr,
                    uintptr_t key_len,
                    const uint8_t *data_ptr,
                    uintptr_t data_len,
                    uint8_t *out);

/*
 Compute HMAC-SHA-384 over `data_len` bytes at `data_ptr` (FIPS 198-1 §4).

 Gated on the service `HMAC-SHA-384`, refused whenever the module is not
 operational, the error state included. Every profile admits it.

 Buffers: `key_ptr`, `key_len` readable bytes, 14 to 65,536; `data_ptr`,
 `data_len` readable bytes, NULL only with a length of 0; `out`, 48
 writable bytes.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - `NullPointer = 10`: `key_ptr` or `out` is NULL, whatever `key_len` is.
 - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`; a
   length exceeds `SIZE_MAX / 2`; a buffer runs past the end of the
   address space; or `out` shares a byte with the key or the data.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `NotOperational = 1`: the module leaves the operational state before
   the key is set.
 - `InvalidInput = 5`: `key_len` is under 14 or over 65,536.
 - `NotOperational = 1`: the module leaves the operational state before
   the MAC is copied.

 A refusal leaves `out` untouched.

 # Safety

 Each non-NULL pointer must be valid for the length `Buffers` states.
 */
int oxi_hmac_sha384(const uint8_t *key_ptr,
                    uintptr_t key_len,
                    const uint8_t *data_ptr,
                    uintptr_t data_len,
                    uint8_t *out);

/*
 Compute HMAC-SHA-512 over `data_len` bytes at `data_ptr` (FIPS 198-1 §4).

 Gated on the service `HMAC-SHA-512`, refused whenever the module is not
 operational, the error state included.

 Buffers: `key_ptr`, `key_len` readable bytes, 14 to 65,536; `data_ptr`,
 `data_len` readable bytes, NULL only with a length of 0; `out`, 64
 writable bytes.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - `NullPointer = 10`: `key_ptr` or `out` is NULL, whatever `key_len` is.
 - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`; a
   length exceeds `SIZE_MAX / 2`; a buffer runs past the end of the
   address space; or `out` shares a byte with the key or the data.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `NotOperational = 1`: the module leaves the operational state before
   the key is set.
 - `InvalidInput = 5`: `key_len` is under 14 or over 65,536.
 - `NotOperational = 1`: the module leaves the operational state before
   the MAC is copied.

 A refusal leaves `out` untouched.

 # Safety

 Each non-NULL pointer must be valid for the length `Buffers` states.
 */
int oxi_hmac_sha512(const uint8_t *key_ptr,
                    uintptr_t key_len,
                    const uint8_t *data_ptr,
                    uintptr_t data_len,
                    uint8_t *out);

/*
 Compute HMAC-SHA3-224 over `data_len` bytes at `data_ptr` (FIPS 198-1
 §4).

 Gated on the service `HMAC-SHA3-224`, refused whenever the module is not
 operational, the error state included.

 Buffers: `key_ptr`, `key_len` readable bytes, 14 to 65,536; `data_ptr`,
 `data_len` readable bytes, NULL only with a length of 0; `out`, 28
 writable bytes.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - `NullPointer = 10`: `key_ptr` or `out` is NULL, whatever `key_len` is.
 - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`; a
   length exceeds `SIZE_MAX / 2`; a buffer runs past the end of the
   address space; or `out` shares a byte with the key or the data.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `NotOperational = 1`: the module leaves the operational state before
   the key is set.
 - `InvalidInput = 5`: `key_len` is under 14 or over 65,536.
 - `NotOperational = 1`: the module leaves the operational state before
   the MAC is copied.

 A refusal leaves `out` untouched.

 # Safety

 Each non-NULL pointer must be valid for the length `Buffers` states.
 */
int oxi_hmac_sha3_224(const uint8_t *key_ptr,
                      uintptr_t key_len,
                      const uint8_t *data_ptr,
                      uintptr_t data_len,
                      uint8_t *out);

/*
 Compute HMAC-SHA3-256 over `data_len` bytes at `data_ptr` (FIPS 198-1
 §4).

 Gated on the service `HMAC-SHA3-256`, refused whenever the module is not
 operational, the error state included.

 Buffers: `key_ptr`, `key_len` readable bytes, 14 to 65,536; `data_ptr`,
 `data_len` readable bytes, NULL only with a length of 0; `out`, 32
 writable bytes.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - `NullPointer = 10`: `key_ptr` or `out` is NULL, whatever `key_len` is.
 - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`; a
   length exceeds `SIZE_MAX / 2`; a buffer runs past the end of the
   address space; or `out` shares a byte with the key or the data.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `NotOperational = 1`: the module leaves the operational state before
   the key is set.
 - `InvalidInput = 5`: `key_len` is under 14 or over 65,536.
 - `NotOperational = 1`: the module leaves the operational state before
   the MAC is copied.

 A refusal leaves `out` untouched.

 # Safety

 Each non-NULL pointer must be valid for the length `Buffers` states.
 */
int oxi_hmac_sha3_256(const uint8_t *key_ptr,
                      uintptr_t key_len,
                      const uint8_t *data_ptr,
                      uintptr_t data_len,
                      uint8_t *out);

/*
 Compute HMAC-SHA3-384 over `data_len` bytes at `data_ptr` (FIPS 198-1
 §4).

 Gated on the service `HMAC-SHA3-384`, refused whenever the module is not
 operational, the error state included.

 Buffers: `key_ptr`, `key_len` readable bytes, 14 to 65,536; `data_ptr`,
 `data_len` readable bytes, NULL only with a length of 0; `out`, 48
 writable bytes.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - `NullPointer = 10`: `key_ptr` or `out` is NULL, whatever `key_len` is.
 - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`; a
   length exceeds `SIZE_MAX / 2`; a buffer runs past the end of the
   address space; or `out` shares a byte with the key or the data.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `NotOperational = 1`: the module leaves the operational state before
   the key is set.
 - `InvalidInput = 5`: `key_len` is under 14 or over 65,536.
 - `NotOperational = 1`: the module leaves the operational state before
   the MAC is copied.

 A refusal leaves `out` untouched.

 # Safety

 Each non-NULL pointer must be valid for the length `Buffers` states.
 */
int oxi_hmac_sha3_384(const uint8_t *key_ptr,
                      uintptr_t key_len,
                      const uint8_t *data_ptr,
                      uintptr_t data_len,
                      uint8_t *out);

/*
 Compute HMAC-SHA3-512 over `data_len` bytes at `data_ptr` (FIPS 198-1
 §4).

 Gated on the service `HMAC-SHA3-512`, refused whenever the module is not
 operational, the error state included.

 Buffers: `key_ptr`, `key_len` readable bytes, 14 to 65,536; `data_ptr`,
 `data_len` readable bytes, NULL only with a length of 0; `out`, 64
 writable bytes.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - `NullPointer = 10`: `key_ptr` or `out` is NULL, whatever `key_len` is.
 - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`; a
   length exceeds `SIZE_MAX / 2`; a buffer runs past the end of the
   address space; or `out` shares a byte with the key or the data.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `NotOperational = 1`: the module leaves the operational state before
   the key is set.
 - `InvalidInput = 5`: `key_len` is under 14 or over 65,536.
 - `NotOperational = 1`: the module leaves the operational state before
   the MAC is copied.

 A refusal leaves `out` untouched.

 # Safety

 Each non-NULL pointer must be valid for the length `Buffers` states.
 */
int oxi_hmac_sha3_512(const uint8_t *key_ptr,
                      uintptr_t key_len,
                      const uint8_t *data_ptr,
                      uintptr_t data_len,
                      uint8_t *out);

/*
 Verify `mac` as the HMAC-SHA-256 of `data_len` bytes at `data_ptr`
 (FIPS 198-1 §4).

 Gated on the service `HMAC-SHA-256`, refused whenever the module is not
 operational, the error state included. The module computes the MAC,
 compares all 32 bytes with `mac` without an exit at the first difference,
 and does not return it. To check a truncated MAC, compute the MAC with
 [`oxi_hmac_sha256`], truncate it and compare with `oxi_secret_eq`.

 Buffers: `key_ptr`, `key_len` readable bytes, 14 to 65,536; `data_ptr`,
 `data_len` readable bytes, NULL only with a length of 0; `mac`, 32
 readable bytes, the received MAC. The three may overlap. Nothing is
 written.

 Returns `Ok = 0` when the MAC verifies, otherwise the first of, in this
 order:
 - `NullPointer = 10`: `key_ptr` or `mac` is NULL, whatever `key_len` is.
 - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`; a
   length exceeds `SIZE_MAX / 2`; or a buffer runs past the end of the
   address space.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `NotOperational = 1`: the module leaves the operational state before
   the key is set or the message is absorbed.
 - `InvalidInput = 5`: `key_len` is under 14 or over 65,536, or the
   message is longer than 2^61 − 65 bytes.
 - `NotOperational = 1`: the module has failed. The module state is read
   again after the comparison, and this is returned in place of 0 and of
   22.
 - `TagMismatch = 22`: `mac` is not the MAC of the data under the key.

 # Safety

 Each non-NULL pointer must be valid for the length `Buffers` states.
 */
int oxi_hmac_sha256_verify(const uint8_t *key_ptr,
                           uintptr_t key_len,
                           const uint8_t *data_ptr,
                           uintptr_t data_len,
                           const uint8_t *mac);

/*
 Verify `mac` as the HMAC-SHA-384 of `data_len` bytes at `data_ptr`
 (FIPS 198-1 §4).

 Gated on the service `HMAC-SHA-384`, refused whenever the module is not
 operational, the error state included. Every profile admits it. The module
 computes the MAC, compares all 48 bytes with `mac` without an exit at the
 first difference, and does not return it. To check a truncated MAC,
 compute the MAC with [`oxi_hmac_sha384`], truncate it and compare with
 `oxi_secret_eq`.

 Buffers: `key_ptr`, `key_len` readable bytes, 14 to 65,536; `data_ptr`,
 `data_len` readable bytes, NULL only with a length of 0; `mac`, 48
 readable bytes, the received MAC. The three may overlap. Nothing is
 written.

 Returns `Ok = 0` when the MAC verifies, otherwise the first of, in this
 order:
 - `NullPointer = 10`: `key_ptr` or `mac` is NULL, whatever `key_len` is.
 - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`; a
   length exceeds `SIZE_MAX / 2`; or a buffer runs past the end of the
   address space.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `NotOperational = 1`: the module leaves the operational state before
   the key is set.
 - `InvalidInput = 5`: `key_len` is under 14 or over 65,536.
 - `NotOperational = 1`: the module has failed. The module state is read
   again after the comparison, and this is returned in place of 0 and of
   22.
 - `TagMismatch = 22`: `mac` is not the MAC of the data under the key.

 # Safety

 Each non-NULL pointer must be valid for the length `Buffers` states.
 */
int oxi_hmac_sha384_verify(const uint8_t *key_ptr,
                           uintptr_t key_len,
                           const uint8_t *data_ptr,
                           uintptr_t data_len,
                           const uint8_t *mac);

/*
 Verify `mac` as the HMAC-SHA-512 of `data_len` bytes at `data_ptr`
 (FIPS 198-1 §4).

 Gated on the service `HMAC-SHA-512`, refused whenever the module is not
 operational, the error state included. The module computes the MAC,
 compares all 64 bytes with `mac` without an exit at the first difference,
 and does not return it. To check a truncated MAC, compute the MAC with
 [`oxi_hmac_sha512`], truncate it and compare with `oxi_secret_eq`.

 Buffers: `key_ptr`, `key_len` readable bytes, 14 to 65,536; `data_ptr`,
 `data_len` readable bytes, NULL only with a length of 0; `mac`, 64
 readable bytes, the received MAC. The three may overlap. Nothing is
 written.

 Returns `Ok = 0` when the MAC verifies, otherwise the first of, in this
 order:
 - `NullPointer = 10`: `key_ptr` or `mac` is NULL, whatever `key_len` is.
 - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`; a
   length exceeds `SIZE_MAX / 2`; or a buffer runs past the end of the
   address space.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `NotOperational = 1`: the module leaves the operational state before
   the key is set.
 - `InvalidInput = 5`: `key_len` is under 14 or over 65,536.
 - `NotOperational = 1`: the module has failed. The module state is read
   again after the comparison, and this is returned in place of 0 and of
   22.
 - `TagMismatch = 22`: `mac` is not the MAC of the data under the key.

 # Safety

 Each non-NULL pointer must be valid for the length `Buffers` states.
 */
int oxi_hmac_sha512_verify(const uint8_t *key_ptr,
                           uintptr_t key_len,
                           const uint8_t *data_ptr,
                           uintptr_t data_len,
                           const uint8_t *mac);

/*
 Verify `mac` as the HMAC-SHA3-224 of `data_len` bytes at `data_ptr`
 (FIPS 198-1 §4).

 Gated on the service `HMAC-SHA3-224`, refused whenever the module is not
 operational, the error state included. The module computes the MAC,
 compares all 28 bytes with `mac` without an exit at the first difference,
 and does not return it. To check a truncated MAC, compute the MAC with
 [`oxi_hmac_sha3_224`], truncate it and compare with `oxi_secret_eq`.

 Buffers: `key_ptr`, `key_len` readable bytes, 14 to 65,536; `data_ptr`,
 `data_len` readable bytes, NULL only with a length of 0; `mac`, 28
 readable bytes, the received MAC. The three may overlap. Nothing is
 written.

 Returns `Ok = 0` when the MAC verifies, otherwise the first of, in this
 order:
 - `NullPointer = 10`: `key_ptr` or `mac` is NULL, whatever `key_len` is.
 - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`; a
   length exceeds `SIZE_MAX / 2`; or a buffer runs past the end of the
   address space.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `NotOperational = 1`: the module leaves the operational state before
   the key is set.
 - `InvalidInput = 5`: `key_len` is under 14 or over 65,536.
 - `NotOperational = 1`: the module has failed. The module state is read
   again after the comparison, and this is returned in place of 0 and of
   22.
 - `TagMismatch = 22`: `mac` is not the MAC of the data under the key.

 # Safety

 Each non-NULL pointer must be valid for the length `Buffers` states.
 */
int oxi_hmac_sha3_224_verify(const uint8_t *key_ptr,
                             uintptr_t key_len,
                             const uint8_t *data_ptr,
                             uintptr_t data_len,
                             const uint8_t *mac);

/*
 Verify `mac` as the HMAC-SHA3-256 of `data_len` bytes at `data_ptr`
 (FIPS 198-1 §4).

 Gated on the service `HMAC-SHA3-256`, refused whenever the module is not
 operational, the error state included. The module computes the MAC,
 compares all 32 bytes with `mac` without an exit at the first difference,
 and does not return it. To check a truncated MAC, compute the MAC with
 [`oxi_hmac_sha3_256`], truncate it and compare with `oxi_secret_eq`.

 Buffers: `key_ptr`, `key_len` readable bytes, 14 to 65,536; `data_ptr`,
 `data_len` readable bytes, NULL only with a length of 0; `mac`, 32
 readable bytes, the received MAC. The three may overlap. Nothing is
 written.

 Returns `Ok = 0` when the MAC verifies, otherwise the first of, in this
 order:
 - `NullPointer = 10`: `key_ptr` or `mac` is NULL, whatever `key_len` is.
 - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`; a
   length exceeds `SIZE_MAX / 2`; or a buffer runs past the end of the
   address space.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `NotOperational = 1`: the module leaves the operational state before
   the key is set.
 - `InvalidInput = 5`: `key_len` is under 14 or over 65,536.
 - `NotOperational = 1`: the module has failed. The module state is read
   again after the comparison, and this is returned in place of 0 and of
   22.
 - `TagMismatch = 22`: `mac` is not the MAC of the data under the key.

 # Safety

 Each non-NULL pointer must be valid for the length `Buffers` states.
 */
int oxi_hmac_sha3_256_verify(const uint8_t *key_ptr,
                             uintptr_t key_len,
                             const uint8_t *data_ptr,
                             uintptr_t data_len,
                             const uint8_t *mac);

/*
 Verify `mac` as the HMAC-SHA3-384 of `data_len` bytes at `data_ptr`
 (FIPS 198-1 §4).

 Gated on the service `HMAC-SHA3-384`, refused whenever the module is not
 operational, the error state included. The module computes the MAC,
 compares all 48 bytes with `mac` without an exit at the first difference,
 and does not return it. To check a truncated MAC, compute the MAC with
 [`oxi_hmac_sha3_384`], truncate it and compare with `oxi_secret_eq`.

 Buffers: `key_ptr`, `key_len` readable bytes, 14 to 65,536; `data_ptr`,
 `data_len` readable bytes, NULL only with a length of 0; `mac`, 48
 readable bytes, the received MAC. The three may overlap. Nothing is
 written.

 Returns `Ok = 0` when the MAC verifies, otherwise the first of, in this
 order:
 - `NullPointer = 10`: `key_ptr` or `mac` is NULL, whatever `key_len` is.
 - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`; a
   length exceeds `SIZE_MAX / 2`; or a buffer runs past the end of the
   address space.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `NotOperational = 1`: the module leaves the operational state before
   the key is set.
 - `InvalidInput = 5`: `key_len` is under 14 or over 65,536.
 - `NotOperational = 1`: the module has failed. The module state is read
   again after the comparison, and this is returned in place of 0 and of
   22.
 - `TagMismatch = 22`: `mac` is not the MAC of the data under the key.

 # Safety

 Each non-NULL pointer must be valid for the length `Buffers` states.
 */
int oxi_hmac_sha3_384_verify(const uint8_t *key_ptr,
                             uintptr_t key_len,
                             const uint8_t *data_ptr,
                             uintptr_t data_len,
                             const uint8_t *mac);

/*
 Verify `mac` as the HMAC-SHA3-512 of `data_len` bytes at `data_ptr`
 (FIPS 198-1 §4).

 Gated on the service `HMAC-SHA3-512`, refused whenever the module is not
 operational, the error state included. The module computes the MAC,
 compares all 64 bytes with `mac` without an exit at the first difference,
 and does not return it. To check a truncated MAC, compute the MAC with
 [`oxi_hmac_sha3_512`], truncate it and compare with `oxi_secret_eq`.

 Buffers: `key_ptr`, `key_len` readable bytes, 14 to 65,536; `data_ptr`,
 `data_len` readable bytes, NULL only with a length of 0; `mac`, 64
 readable bytes, the received MAC. The three may overlap. Nothing is
 written.

 Returns `Ok = 0` when the MAC verifies, otherwise the first of, in this
 order:
 - `NullPointer = 10`: `key_ptr` or `mac` is NULL, whatever `key_len` is.
 - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`; a
   length exceeds `SIZE_MAX / 2`; or a buffer runs past the end of the
   address space.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `NotOperational = 1`: the module leaves the operational state before
   the key is set.
 - `InvalidInput = 5`: `key_len` is under 14 or over 65,536.
 - `NotOperational = 1`: the module has failed. The module state is read
   again after the comparison, and this is returned in place of 0 and of
   22.
 - `TagMismatch = 22`: `mac` is not the MAC of the data under the key.

 # Safety

 Each non-NULL pointer must be valid for the length `Buffers` states.
 */
int oxi_hmac_sha3_512_verify(const uint8_t *key_ptr,
                             uintptr_t key_len,
                             const uint8_t *data_ptr,
                             uintptr_t data_len,
                             const uint8_t *mac);

/*
 Compute `out_len` bytes of SHAKE128 output over `data_len` bytes at
 `data_ptr` (FIPS 202 §6.2).

 Gated on the service `SHAKE128`, refused whenever the module is not
 operational, the error state included. For more output than one call
 serves, use an [`OxiShake`] handle.

 Buffers: `data_ptr`, `data_len` readable bytes, NULL only with a length
 of 0; `out`, `out_len` writable bytes, 0 to 65,536, never NULL.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - `NullPointer = 10`: `out` is NULL, whatever `out_len` is.
 - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`; a
   length exceeds `SIZE_MAX / 2`; a buffer runs past the end of the
   address space; or `out` shares a byte with the data.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `OutputTooLong = 12`: `out_len` exceeds 65,536.
 - `Internal = 255`: no memory can be had for the staged output.
 - `NotOperational = 1`: the module leaves the operational state before
   the output is copied.

 A refusal leaves `out` untouched.

 # Safety

 Each non-NULL pointer must be valid for the length `Buffers` states.
 */
int oxi_shake128(const uint8_t *data_ptr, uintptr_t data_len, uint8_t *out, uintptr_t out_len);

/*
 Compute `out_len` bytes of SHAKE256 output over `data_len` bytes at
 `data_ptr` (FIPS 202 §6.2).

 Gated on the service `SHAKE256`, refused whenever the module is not
 operational, the error state included. For more output than one call
 serves, use an [`OxiShake`] handle.

 Buffers: `data_ptr`, `data_len` readable bytes, NULL only with a length
 of 0; `out`, `out_len` writable bytes, 0 to 65,536, never NULL.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - `NullPointer = 10`: `out` is NULL, whatever `out_len` is.
 - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`; a
   length exceeds `SIZE_MAX / 2`; a buffer runs past the end of the
   address space; or `out` shares a byte with the data.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `OutputTooLong = 12`: `out_len` exceeds 65,536.
 - `Internal = 255`: no memory can be had for the staged output.
 - `NotOperational = 1`: the module leaves the operational state before
   the output is copied.

 A refusal leaves `out` untouched.

 # Safety

 Each non-NULL pointer must be valid for the length `Buffers` states.
 */
int oxi_shake256(const uint8_t *data_ptr, uintptr_t data_len, uint8_t *out, uintptr_t out_len);

/*
 Construct a handle that computes one SHA-224 digest.

 Gated on the service `SHA-224`, refused whenever the module is not
 operational, the error state included. The caller owns the handle and
 releases it with [`oxi_hash_free`].

 Buffers: `out`, one writable pointer, which receives the handle.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - `NullPointer = 10`: `out` is NULL.
 - `InvalidInput = 5`: the pointer at `out` runs past the end of the
   address space.
 - `NotOperational = 1`: the module is not operational.
 - `Internal = 255`: no memory can be had for the handle.
 - `NotOperational = 1`: the module leaves the operational state before
   the object is built.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `NotOperational = 1`: the module leaves the operational state before
   the handle is returned.

 A refusal leaves `*out` untouched.

 # Safety

 `out` must be NULL or valid for a write of one pointer.
 */
int oxi_sha224_new(OxiHash **out);

/*
 Construct a handle that computes one SHA-256 digest.

 Gated on the service `SHA-256`, refused whenever the module is not
 operational, the error state included. The caller owns the handle and
 releases it with [`oxi_hash_free`].

 Buffers: `out`, one writable pointer, which receives the handle.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - `NullPointer = 10`: `out` is NULL.
 - `InvalidInput = 5`: the pointer at `out` runs past the end of the
   address space.
 - `NotOperational = 1`: the module is not operational.
 - `Internal = 255`: no memory can be had for the handle.
 - `NotOperational = 1`: the module leaves the operational state before
   the object is built.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `NotOperational = 1`: the module leaves the operational state before
   the handle is returned.

 A refusal leaves `*out` untouched.

 # Safety

 `out` must be NULL or valid for a write of one pointer.
 */
int oxi_sha256_new(OxiHash **out);

/*
 Construct a handle that computes one SHA-384 digest.

 Gated on the service `SHA-384`, refused whenever the module is not
 operational, the error state included. Every profile admits it. The
 caller owns the handle and releases it with [`oxi_hash_free`].

 Buffers: `out`, one writable pointer, which receives the handle.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - `NullPointer = 10`: `out` is NULL.
 - `InvalidInput = 5`: the pointer at `out` runs past the end of the
   address space.
 - `NotOperational = 1`: the module is not operational.
 - `Internal = 255`: no memory can be had for the handle.
 - `NotOperational = 1`: the module leaves the operational state before
   the object is built.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `NotOperational = 1`: the module leaves the operational state before
   the handle is returned.

 A refusal leaves `*out` untouched.

 # Safety

 `out` must be NULL or valid for a write of one pointer.
 */
int oxi_sha384_new(OxiHash **out);

/*
 Construct a handle that computes one SHA-512 digest.

 Gated on the service `SHA-512`, refused whenever the module is not
 operational, the error state included. The caller owns the handle and
 releases it with [`oxi_hash_free`].

 Buffers: `out`, one writable pointer, which receives the handle.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - `NullPointer = 10`: `out` is NULL.
 - `InvalidInput = 5`: the pointer at `out` runs past the end of the
   address space.
 - `NotOperational = 1`: the module is not operational.
 - `Internal = 255`: no memory can be had for the handle.
 - `NotOperational = 1`: the module leaves the operational state before
   the object is built.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `NotOperational = 1`: the module leaves the operational state before
   the handle is returned.

 A refusal leaves `*out` untouched.

 # Safety

 `out` must be NULL or valid for a write of one pointer.
 */
int oxi_sha512_new(OxiHash **out);

/*
 Construct a handle that computes one SHA-512/224 digest.

 Gated on the service `SHA-512/224`, refused whenever the module is not
 operational, the error state included. The caller owns the handle and
 releases it with [`oxi_hash_free`].

 Buffers: `out`, one writable pointer, which receives the handle.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - `NullPointer = 10`: `out` is NULL.
 - `InvalidInput = 5`: the pointer at `out` runs past the end of the
   address space.
 - `NotOperational = 1`: the module is not operational.
 - `Internal = 255`: no memory can be had for the handle.
 - `NotOperational = 1`: the module leaves the operational state before
   the object is built.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `NotOperational = 1`: the module leaves the operational state before
   the handle is returned.

 A refusal leaves `*out` untouched.

 # Safety

 `out` must be NULL or valid for a write of one pointer.
 */
int oxi_sha512_224_new(OxiHash **out);

/*
 Construct a handle that computes one SHA-512/256 digest.

 Gated on the service `SHA-512/256`, refused whenever the module is not
 operational, the error state included. The caller owns the handle and
 releases it with [`oxi_hash_free`].

 Buffers: `out`, one writable pointer, which receives the handle.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - `NullPointer = 10`: `out` is NULL.
 - `InvalidInput = 5`: the pointer at `out` runs past the end of the
   address space.
 - `NotOperational = 1`: the module is not operational.
 - `Internal = 255`: no memory can be had for the handle.
 - `NotOperational = 1`: the module leaves the operational state before
   the object is built.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `NotOperational = 1`: the module leaves the operational state before
   the handle is returned.

 A refusal leaves `*out` untouched.

 # Safety

 `out` must be NULL or valid for a write of one pointer.
 */
int oxi_sha512_256_new(OxiHash **out);

/*
 Construct a handle that computes one SHA3-224 digest.

 Gated on the service `SHA3-224`, refused whenever the module is not
 operational, the error state included. The caller owns the handle and
 releases it with [`oxi_hash_free`].

 Buffers: `out`, one writable pointer, which receives the handle.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - `NullPointer = 10`: `out` is NULL.
 - `InvalidInput = 5`: the pointer at `out` runs past the end of the
   address space.
 - `NotOperational = 1`: the module is not operational.
 - `Internal = 255`: no memory can be had for the handle.
 - `NotOperational = 1`: the module leaves the operational state before
   the object is built.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `NotOperational = 1`: the module leaves the operational state before
   the handle is returned.

 A refusal leaves `*out` untouched.

 # Safety

 `out` must be NULL or valid for a write of one pointer.
 */
int oxi_sha3_224_new(OxiHash **out);

/*
 Construct a handle that computes one SHA3-256 digest.

 Gated on the service `SHA3-256`, refused whenever the module is not
 operational, the error state included. The caller owns the handle and
 releases it with [`oxi_hash_free`].

 Buffers: `out`, one writable pointer, which receives the handle.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - `NullPointer = 10`: `out` is NULL.
 - `InvalidInput = 5`: the pointer at `out` runs past the end of the
   address space.
 - `NotOperational = 1`: the module is not operational.
 - `Internal = 255`: no memory can be had for the handle.
 - `NotOperational = 1`: the module leaves the operational state before
   the object is built.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `NotOperational = 1`: the module leaves the operational state before
   the handle is returned.

 A refusal leaves `*out` untouched.

 # Safety

 `out` must be NULL or valid for a write of one pointer.
 */
int oxi_sha3_256_new(OxiHash **out);

/*
 Construct a handle that computes one SHA3-384 digest.

 Gated on the service `SHA3-384`, refused whenever the module is not
 operational, the error state included. The caller owns the handle and
 releases it with [`oxi_hash_free`].

 Buffers: `out`, one writable pointer, which receives the handle.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - `NullPointer = 10`: `out` is NULL.
 - `InvalidInput = 5`: the pointer at `out` runs past the end of the
   address space.
 - `NotOperational = 1`: the module is not operational.
 - `Internal = 255`: no memory can be had for the handle.
 - `NotOperational = 1`: the module leaves the operational state before
   the object is built.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `NotOperational = 1`: the module leaves the operational state before
   the handle is returned.

 A refusal leaves `*out` untouched.

 # Safety

 `out` must be NULL or valid for a write of one pointer.
 */
int oxi_sha3_384_new(OxiHash **out);

/*
 Construct a handle that computes one SHA3-512 digest.

 Gated on the service `SHA3-512`, refused whenever the module is not
 operational, the error state included. The caller owns the handle and
 releases it with [`oxi_hash_free`].

 Buffers: `out`, one writable pointer, which receives the handle.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - `NullPointer = 10`: `out` is NULL.
 - `InvalidInput = 5`: the pointer at `out` runs past the end of the
   address space.
 - `NotOperational = 1`: the module is not operational.
 - `Internal = 255`: no memory can be had for the handle.
 - `NotOperational = 1`: the module leaves the operational state before
   the object is built.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `NotOperational = 1`: the module leaves the operational state before
   the handle is returned.

 A refusal leaves `*out` untouched.

 # Safety

 `out` must be NULL or valid for a write of one pointer.
 */
int oxi_sha3_512_new(OxiHash **out);

/*
 Absorb the next `data_len` bytes of a hash handle's message.

 Refused whenever the module is not operational, the error state included.
 `Ok = 0` acknowledges the call only. A SHA-224 or SHA-256 message that
 passes 2^61 − 1 bytes, or another SHA-2 message that passes 2^64 − 1, is
 refused by [`oxi_hash_finalize`]: the update that passes the bound
 returns `Ok = 0` and zeroizes the hash state.

 Buffers: `h`, a handle from an `oxi_sha*_new` function; `data_ptr`,
 `data_len` readable bytes, NULL only with a length of 0.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - `NullPointer = 10`: `h` is NULL.
 - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`;
   `data_len` exceeds `SIZE_MAX / 2`; the data runs past the end of the
   address space; `h` is a handle of another type; or the data shares a
   byte with the handle.
 - `NotOperational = 1`: the module is not operational.
 - `InvalidInput = 5`: a thread of the parent process held the handle at
   `fork`.
 - `Busy = 32`: another call holds the handle.
 - `InvalidInput = 5`: the handle is finalized.

 A refusal leaves the handle as it was. An update during which the module
 fails can return `Ok = 0`: the state is zeroized when the update finds
 the failure, and otherwise when the handle is freed, and no later call on
 the handle releases output.

 # Safety

 `h` must be NULL or a live handle; `data_ptr` NULL or valid for reads of
 `data_len` bytes.
 */
int oxi_hash_update(OxiHash *h, const uint8_t *data_ptr, uintptr_t data_len);

/*
 Write the digest of a hash handle's message to `out` and finalize the
 handle, which then accepts only [`oxi_hash_free`].

 Refused whenever the module is not operational, the error state included.
 Exactly the digest length is written: 28 bytes for SHA-224, SHA-512/224
 and SHA3-224, 32 for SHA-256, SHA-512/256 and SHA3-256, 48 for SHA-384
 and SHA3-384, 64 for SHA-512 and SHA3-512. The bytes of `out` past it are
 untouched.

 Buffers: `h`, a handle from an `oxi_sha*_new` function; `out`, `out_cap`
 writable bytes, at least the digest length.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - `NullPointer = 10`: `h` or `out` is NULL, whatever `out_cap` is.
 - `InvalidInput = 5`: `out_cap` exceeds `SIZE_MAX / 2`; the output runs
   past the end of the address space; `h` is a handle of another type; or
   the output shares a byte with the handle.
 - `NotOperational = 1`: the module is not operational.
 - `InvalidInput = 5`: a thread of the parent process held the handle at
   `fork`.
 - `Busy = 32`: another call holds the handle.
 - `InvalidInput = 5`: the handle is already finalized.
 - `BufferTooSmall = 11`: `out_cap` is below the digest length.
 - `InvalidInput = 5`: a SHA-2 message passed its length bound.
 - `NotOperational = 1`: the module leaves the operational state before
   the digest is copied.

 A refusal leaves `out` untouched. The refusals up to `BufferTooSmall`
 leave the handle as it was. The two after it leave the handle finalized
 and its hash state zeroized, as success does.

 # Safety

 `h` must be NULL or a live handle; `out` NULL or valid for writes of
 `out_cap` bytes.
 */
int oxi_hash_finalize(OxiHash *h, uint8_t *out, uintptr_t out_cap);

/*
 Free a hash handle. NULL is a no-op, and an HMAC, SHAKE, AES key or ECDH
 key handle is not freed and stays live. No other type is checked for.

 Works in every module state. The hash state is zeroized, then every byte
 of the handle, before its memory is released. Freeing a handle another
 thread is using, or freeing one twice, is undefined behaviour.

 # Safety

 `h` must be NULL or a live handle that no other thread is using.
 */
void oxi_hash_free(OxiHash *h);

/*
 Construct a handle that computes one HMAC-SHA-256 MAC under a key of
 `key_len` bytes.

 Gated on the service `HMAC-SHA-256`, refused whenever the module is not
 operational, the error state included. The key is absorbed into the
 handle; the caller keeps its own copy and zeroizes it. The caller owns
 the handle and releases it with [`oxi_hmac_free`].

 Buffers: `key_ptr`, `key_len` readable bytes, 14 to 65,536; `out`, one
 writable pointer, which receives the handle.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - `NullPointer = 10`: `key_ptr` or `out` is NULL, whatever `key_len` is.
 - `InvalidInput = 5`: `key_len` exceeds `SIZE_MAX / 2`; a buffer runs
   past the end of the address space; or the pointer at `out` shares a
   byte with the key.
 - `NotOperational = 1`: the module is not operational.
 - `Internal = 255`: no memory can be had for the handle.
 - `NotOperational = 1`: the module leaves the operational state before
   the key is set.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `InvalidInput = 5`: `key_len` is under 14 or over 65,536.
 - `NotOperational = 1`: the module leaves the operational state before
   the handle is returned.

 A refusal leaves `*out` untouched.

 # Safety

 `key_ptr` must be NULL or valid for reads of `key_len` bytes, and `out`
 NULL or valid for a write of one pointer.
 */
int oxi_hmac_sha256_new(const uint8_t *key_ptr, uintptr_t key_len, OxiHmac **out);

/*
 Construct a handle that computes one HMAC-SHA-384 MAC under a key of
 `key_len` bytes.

 Gated on the service `HMAC-SHA-384`, refused whenever the module is not
 operational, the error state included. Every profile admits it. The key
 is absorbed into the handle; the caller keeps its own copy and zeroizes
 it. The caller owns the handle and releases it with [`oxi_hmac_free`].

 Buffers: `key_ptr`, `key_len` readable bytes, 14 to 65,536; `out`, one
 writable pointer, which receives the handle.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - `NullPointer = 10`: `key_ptr` or `out` is NULL, whatever `key_len` is.
 - `InvalidInput = 5`: `key_len` exceeds `SIZE_MAX / 2`; a buffer runs
   past the end of the address space; or the pointer at `out` shares a
   byte with the key.
 - `NotOperational = 1`: the module is not operational.
 - `Internal = 255`: no memory can be had for the handle.
 - `NotOperational = 1`: the module leaves the operational state before
   the key is set.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `InvalidInput = 5`: `key_len` is under 14 or over 65,536.
 - `NotOperational = 1`: the module leaves the operational state before
   the handle is returned.

 A refusal leaves `*out` untouched.

 # Safety

 `key_ptr` must be NULL or valid for reads of `key_len` bytes, and `out`
 NULL or valid for a write of one pointer.
 */
int oxi_hmac_sha384_new(const uint8_t *key_ptr, uintptr_t key_len, OxiHmac **out);

/*
 Construct a handle that computes one HMAC-SHA-512 MAC under a key of
 `key_len` bytes.

 Gated on the service `HMAC-SHA-512`, refused whenever the module is not
 operational, the error state included. The key is absorbed into the
 handle; the caller keeps its own copy and zeroizes it. The caller owns
 the handle and releases it with [`oxi_hmac_free`].

 Buffers: `key_ptr`, `key_len` readable bytes, 14 to 65,536; `out`, one
 writable pointer, which receives the handle.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - `NullPointer = 10`: `key_ptr` or `out` is NULL, whatever `key_len` is.
 - `InvalidInput = 5`: `key_len` exceeds `SIZE_MAX / 2`; a buffer runs
   past the end of the address space; or the pointer at `out` shares a
   byte with the key.
 - `NotOperational = 1`: the module is not operational.
 - `Internal = 255`: no memory can be had for the handle.
 - `NotOperational = 1`: the module leaves the operational state before
   the key is set.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `InvalidInput = 5`: `key_len` is under 14 or over 65,536.
 - `NotOperational = 1`: the module leaves the operational state before
   the handle is returned.

 A refusal leaves `*out` untouched.

 # Safety

 `key_ptr` must be NULL or valid for reads of `key_len` bytes, and `out`
 NULL or valid for a write of one pointer.
 */
int oxi_hmac_sha512_new(const uint8_t *key_ptr, uintptr_t key_len, OxiHmac **out);

/*
 Construct a handle that computes one HMAC-SHA3-224 MAC under a key of
 `key_len` bytes.

 Gated on the service `HMAC-SHA3-224`, refused whenever the module is not
 operational, the error state included. The key is absorbed into the
 handle; the caller keeps its own copy and zeroizes it. The caller owns
 the handle and releases it with [`oxi_hmac_free`].

 Buffers: `key_ptr`, `key_len` readable bytes, 14 to 65,536; `out`, one
 writable pointer, which receives the handle.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - `NullPointer = 10`: `key_ptr` or `out` is NULL, whatever `key_len` is.
 - `InvalidInput = 5`: `key_len` exceeds `SIZE_MAX / 2`; a buffer runs
   past the end of the address space; or the pointer at `out` shares a
   byte with the key.
 - `NotOperational = 1`: the module is not operational.
 - `Internal = 255`: no memory can be had for the handle.
 - `NotOperational = 1`: the module leaves the operational state before
   the key is set.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `InvalidInput = 5`: `key_len` is under 14 or over 65,536.
 - `NotOperational = 1`: the module leaves the operational state before
   the handle is returned.

 A refusal leaves `*out` untouched.

 # Safety

 `key_ptr` must be NULL or valid for reads of `key_len` bytes, and `out`
 NULL or valid for a write of one pointer.
 */
int oxi_hmac_sha3_224_new(const uint8_t *key_ptr, uintptr_t key_len, OxiHmac **out);

/*
 Construct a handle that computes one HMAC-SHA3-256 MAC under a key of
 `key_len` bytes.

 Gated on the service `HMAC-SHA3-256`, refused whenever the module is not
 operational, the error state included. The key is absorbed into the
 handle; the caller keeps its own copy and zeroizes it. The caller owns
 the handle and releases it with [`oxi_hmac_free`].

 Buffers: `key_ptr`, `key_len` readable bytes, 14 to 65,536; `out`, one
 writable pointer, which receives the handle.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - `NullPointer = 10`: `key_ptr` or `out` is NULL, whatever `key_len` is.
 - `InvalidInput = 5`: `key_len` exceeds `SIZE_MAX / 2`; a buffer runs
   past the end of the address space; or the pointer at `out` shares a
   byte with the key.
 - `NotOperational = 1`: the module is not operational.
 - `Internal = 255`: no memory can be had for the handle.
 - `NotOperational = 1`: the module leaves the operational state before
   the key is set.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `InvalidInput = 5`: `key_len` is under 14 or over 65,536.
 - `NotOperational = 1`: the module leaves the operational state before
   the handle is returned.

 A refusal leaves `*out` untouched.

 # Safety

 `key_ptr` must be NULL or valid for reads of `key_len` bytes, and `out`
 NULL or valid for a write of one pointer.
 */
int oxi_hmac_sha3_256_new(const uint8_t *key_ptr, uintptr_t key_len, OxiHmac **out);

/*
 Construct a handle that computes one HMAC-SHA3-384 MAC under a key of
 `key_len` bytes.

 Gated on the service `HMAC-SHA3-384`, refused whenever the module is not
 operational, the error state included. The key is absorbed into the
 handle; the caller keeps its own copy and zeroizes it. The caller owns
 the handle and releases it with [`oxi_hmac_free`].

 Buffers: `key_ptr`, `key_len` readable bytes, 14 to 65,536; `out`, one
 writable pointer, which receives the handle.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - `NullPointer = 10`: `key_ptr` or `out` is NULL, whatever `key_len` is.
 - `InvalidInput = 5`: `key_len` exceeds `SIZE_MAX / 2`; a buffer runs
   past the end of the address space; or the pointer at `out` shares a
   byte with the key.
 - `NotOperational = 1`: the module is not operational.
 - `Internal = 255`: no memory can be had for the handle.
 - `NotOperational = 1`: the module leaves the operational state before
   the key is set.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `InvalidInput = 5`: `key_len` is under 14 or over 65,536.
 - `NotOperational = 1`: the module leaves the operational state before
   the handle is returned.

 A refusal leaves `*out` untouched.

 # Safety

 `key_ptr` must be NULL or valid for reads of `key_len` bytes, and `out`
 NULL or valid for a write of one pointer.
 */
int oxi_hmac_sha3_384_new(const uint8_t *key_ptr, uintptr_t key_len, OxiHmac **out);

/*
 Construct a handle that computes one HMAC-SHA3-512 MAC under a key of
 `key_len` bytes.

 Gated on the service `HMAC-SHA3-512`, refused whenever the module is not
 operational, the error state included. The key is absorbed into the
 handle; the caller keeps its own copy and zeroizes it. The caller owns
 the handle and releases it with [`oxi_hmac_free`].

 Buffers: `key_ptr`, `key_len` readable bytes, 14 to 65,536; `out`, one
 writable pointer, which receives the handle.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - `NullPointer = 10`: `key_ptr` or `out` is NULL, whatever `key_len` is.
 - `InvalidInput = 5`: `key_len` exceeds `SIZE_MAX / 2`; a buffer runs
   past the end of the address space; or the pointer at `out` shares a
   byte with the key.
 - `NotOperational = 1`: the module is not operational.
 - `Internal = 255`: no memory can be had for the handle.
 - `NotOperational = 1`: the module leaves the operational state before
   the key is set.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `InvalidInput = 5`: `key_len` is under 14 or over 65,536.
 - `NotOperational = 1`: the module leaves the operational state before
   the handle is returned.

 A refusal leaves `*out` untouched.

 # Safety

 `key_ptr` must be NULL or valid for reads of `key_len` bytes, and `out`
 NULL or valid for a write of one pointer.
 */
int oxi_hmac_sha3_512_new(const uint8_t *key_ptr, uintptr_t key_len, OxiHmac **out);

/*
 Absorb the next `data_len` bytes of an HMAC handle's message.

 Refused whenever the module is not operational, the error state included.
 `Ok = 0` acknowledges the call only. An HMAC-SHA-256 message that passes
 2^61 − 65 bytes, or an HMAC-SHA-384 or HMAC-SHA-512 message that passes
 2^64 − 129, is refused by [`oxi_hmac_finalize`] and [`oxi_hmac_verify`]:
 the update that passes the bound returns `Ok = 0` and zeroizes the keyed
 state.

 Buffers: `h`, a handle from an `oxi_hmac_sha*_new` function; `data_ptr`,
 `data_len` readable bytes, NULL only with a length of 0.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - `NullPointer = 10`: `h` is NULL.
 - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`;
   `data_len` exceeds `SIZE_MAX / 2`; the data runs past the end of the
   address space; `h` is a handle of another type; or the data shares a
   byte with the handle.
 - `NotOperational = 1`: the module is not operational.
 - `InvalidInput = 5`: a thread of the parent process held the handle at
   `fork`.
 - `Busy = 32`: another call holds the handle.
 - `InvalidInput = 5`: the handle is finalized.

 A refusal leaves the handle as it was. An update during which the module
 fails can return `Ok = 0`: the state is zeroized when the update finds
 the failure, and otherwise when the handle is freed, and no later call on
 the handle releases output.

 # Safety

 `h` must be NULL or a live handle; `data_ptr` NULL or valid for reads of
 `data_len` bytes.
 */
int oxi_hmac_update(OxiHmac *h, const uint8_t *data_ptr, uintptr_t data_len);

/*
 Write the MAC of an HMAC handle's message to `mac_out` and finalize the
 handle, which then accepts only [`oxi_hmac_free`].

 Refused whenever the module is not operational, the error state included.
 Exactly the MAC length is written: 28 bytes for HMAC-SHA3-224, 32 for
 HMAC-SHA-256 and HMAC-SHA3-256, 48 for HMAC-SHA-384 and HMAC-SHA3-384, 64
 for HMAC-SHA-512 and HMAC-SHA3-512. The bytes of `mac_out` past it are
 untouched.

 Buffers: `h`, a handle from an `oxi_hmac_sha*_new` function; `mac_out`,
 `mac_cap` writable bytes, at least the MAC length.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - `NullPointer = 10`: `h` or `mac_out` is NULL, whatever `mac_cap` is.
 - `InvalidInput = 5`: `mac_cap` exceeds `SIZE_MAX / 2`; the output runs
   past the end of the address space; `h` is a handle of another type; or
   the output shares a byte with the handle.
 - `NotOperational = 1`: the module is not operational.
 - `InvalidInput = 5`: a thread of the parent process held the handle at
   `fork`.
 - `Busy = 32`: another call holds the handle.
 - `InvalidInput = 5`: the handle is already finalized.
 - `BufferTooSmall = 11`: `mac_cap` is below the MAC length.
 - `InvalidInput = 5`: an HMAC-SHA-2 message passed its length bound.
 - `NotOperational = 1`: the module leaves the operational state before
   the MAC is copied.

 A refusal leaves `mac_out` untouched. The refusals up to `BufferTooSmall`
 leave the handle as it was. The two after it leave the handle finalized
 and its keyed state zeroized, as success does.

 # Safety

 `h` must be NULL or a live handle; `mac_out` NULL or valid for writes of
 `mac_cap` bytes.
 */
int oxi_hmac_finalize(OxiHmac *h, uint8_t *mac_out, uintptr_t mac_cap);

/*
 Verify `mac` as the MAC of an HMAC handle's message and finalize the
 handle, which then accepts only [`oxi_hmac_free`].

 Refused whenever the module is not operational, the error state included.
 The module computes the MAC, compares all its bytes with `mac` without an
 exit at the first difference, and does not return it. `mac_len` is the MAC
 length: 28 bytes for HMAC-SHA3-224, 32 for HMAC-SHA-256 and HMAC-SHA3-256,
 48 for HMAC-SHA-384 and HMAC-SHA3-384, 64 for HMAC-SHA-512 and
 HMAC-SHA3-512. To check a truncated MAC, compute the MAC with
 [`oxi_hmac_finalize`], truncate it and compare with `oxi_secret_eq`.

 Buffers: `h`, a handle from an `oxi_hmac_sha*_new` function; `mac`,
 `mac_len` readable bytes, the received MAC.

 Returns `Ok = 0` when the MAC verifies, otherwise the first of, in this
 order:
 - `NullPointer = 10`: `h` or `mac` is NULL, whatever `mac_len` is.
 - `InvalidInput = 5`: `mac_len` exceeds `SIZE_MAX / 2`; the received MAC
   runs past the end of the address space; `h` is a handle of another type;
   or the received MAC shares a byte with the handle.
 - `NotOperational = 1`: the module is not operational.
 - `InvalidInput = 5`: a thread of the parent process held the handle at
   `fork`.
 - `Busy = 32`: another call holds the handle.
 - `InvalidInput = 5`: the handle is already finalized.
 - `InvalidInput = 5`: `mac_len` is not the handle's MAC length.
 - `NotOperational = 1`: the module leaves the operational state before
   the MAC is computed.
 - `InvalidInput = 5`: an HMAC-SHA-2 message passed its length bound.
 - `NotOperational = 1`: the module has failed. The module state is read
   again after the comparison, and this is returned in place of 0 and of
   22.
 - `TagMismatch = 22`: `mac` is not the MAC of the message under the
   handle's key.

 The refusals up to the one for a `mac_len` that is not the MAC length
 leave the handle as it was. The codes after it leave the handle finalized
 and its keyed state zeroized, as success does.

 # Safety

 `h` must be NULL or a live handle; `mac` NULL or valid for reads of
 `mac_len` bytes.
 */
int oxi_hmac_verify(OxiHmac *h, const uint8_t *mac, uintptr_t mac_len);

/*
 Free an HMAC handle. NULL is a no-op, and a hash, SHAKE, AES key or ECDH
 key handle is not freed and stays live. No other type is checked for.

 Works in every module state. The keyed state is zeroized, then every byte
 of the handle, before its memory is released. Freeing a handle another
 thread is using, or freeing one twice, is undefined behaviour.

 # Safety

 `h` must be NULL or a live handle that no other thread is using.
 */
void oxi_hmac_free(OxiHmac *h);

/*
 Construct a handle that computes one SHAKE128 output string.

 Gated on the service `SHAKE128`, refused whenever the module is not
 operational, the error state included. The caller owns the handle and
 releases it with [`oxi_shake_free`].

 Buffers: `out`, one writable pointer, which receives the handle.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - `NullPointer = 10`: `out` is NULL.
 - `InvalidInput = 5`: the pointer at `out` runs past the end of the
   address space.
 - `NotOperational = 1`: the module is not operational.
 - `Internal = 255`: no memory can be had for the handle.
 - `NotOperational = 1`: the module leaves the operational state before
   the object is built.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `NotOperational = 1`: the module leaves the operational state before
   the handle is returned.

 A refusal leaves `*out` untouched.

 # Safety

 `out` must be NULL or valid for a write of one pointer.
 */
int oxi_shake128_new(OxiShake **out);

/*
 Construct a handle that computes one SHAKE256 output string.

 Gated on the service `SHAKE256`, refused whenever the module is not
 operational, the error state included. The caller owns the handle and
 releases it with [`oxi_shake_free`].

 Buffers: `out`, one writable pointer, which receives the handle.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - `NullPointer = 10`: `out` is NULL.
 - `InvalidInput = 5`: the pointer at `out` runs past the end of the
   address space.
 - `NotOperational = 1`: the module is not operational.
 - `Internal = 255`: no memory can be had for the handle.
 - `NotOperational = 1`: the module leaves the operational state before
   the object is built.
 - `AlgorithmRestricted = 6`: the active profile does not admit the
   service.
 - `NotOperational = 1`: the module leaves the operational state before
   the handle is returned.

 A refusal leaves `*out` untouched.

 # Safety

 `out` must be NULL or valid for a write of one pointer.
 */
int oxi_shake256_new(OxiShake **out);

/*
 Absorb the next `data_len` bytes of a SHAKE handle's message. The first
 [`oxi_shake_squeeze`] ends the message.

 Refused whenever the module is not operational, the error state included.
 `Ok = 0` acknowledges the call only.

 Buffers: `h`, a handle from [`oxi_shake128_new`] or [`oxi_shake256_new`];
 `data_ptr`, `data_len` readable bytes, NULL only with a length of 0.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - `NullPointer = 10`: `h` is NULL.
 - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`;
   `data_len` exceeds `SIZE_MAX / 2`; the data runs past the end of the
   address space; `h` is a handle of another type; or the data shares a
   byte with the handle.
 - `NotOperational = 1`: the module is not operational.
 - `InvalidInput = 5`: a thread of the parent process held the handle at
   `fork`.
 - `Busy = 32`: another call holds the handle.
 - `InvalidInput = 5`: the handle has been squeezed or is finalized.

 A refusal leaves the handle as it was. An update during which the module
 fails can return `Ok = 0`: the state is zeroized when the update finds
 the failure, and otherwise when the handle is freed, and no later call on
 the handle releases output.

 # Safety

 `h` must be NULL or a live handle; `data_ptr` NULL or valid for reads of
 `data_len` bytes.
 */
int oxi_shake_update(OxiShake *h, const uint8_t *data_ptr, uintptr_t data_len);

/*
 Write the next `out_len` bytes of a SHAKE handle's output string to
 `out`. The first call, one of length 0 included, ends the message.

 Refused whenever the module is not operational, the error state included.
 Successive calls return successive bytes, so a longer output is read in
 several calls.

 Buffers: `h`, a handle from [`oxi_shake128_new`] or [`oxi_shake256_new`];
 `out`, `out_len` writable bytes, 0 to 65,536, never NULL.

 Returns `Ok = 0` on success, otherwise the first of, in this order:
 - `NullPointer = 10`: `h` or `out` is NULL, whatever `out_len` is.
 - `InvalidInput = 5`: `out_len` exceeds `SIZE_MAX / 2`; the output runs
   past the end of the address space; `h` is a handle of another type; or
   the output shares a byte with the handle.
 - `NotOperational = 1`: the module is not operational.
 - `InvalidInput = 5`: a thread of the parent process held the handle at
   `fork`.
 - `Busy = 32`: another call holds the handle.
 - `InvalidInput = 5`: the handle is finalized.
 - `OutputTooLong = 12`: `out_len` exceeds 65,536.
 - `Internal = 255`: no memory can be had for the staged output.
 - `NotOperational = 1`: the module leaves the operational state before
   the output is copied.

 A refusal leaves `out` untouched. The refusals up to `Internal` leave the
 handle as it was, still absorbing if it was. The one after it leaves the
 handle finalized and its state zeroized: only [`oxi_shake_free`] accepts
 it.

 # Safety

 `h` must be NULL or a live handle; `out` NULL or valid for writes of
 `out_len` bytes.
 */
int oxi_shake_squeeze(OxiShake *h, uint8_t *out, uintptr_t out_len);

/*
 Free a SHAKE handle. NULL is a no-op, and a hash, HMAC, AES key or ECDH
 key handle is not freed and stays live. No other type is checked for.

 Works in every module state. The sponge state is zeroized, then every
 byte of the handle, before its memory is released. Freeing a handle
 another thread is using, or freeing one twice, is undefined behaviour.

 # Safety

 `h` must be NULL or a live handle that no other thread is using.
 */
void oxi_shake_free(OxiShake *h);

/*
 Construct an uninstantiated handle holding HMAC_DRBG with SHA-256.

 Writes the handle to `*out` and returns `Ok = 0`. The caller owns it and
 releases it with `oxi_drbg_free`. Instantiate it with
 `oxi_drbg_instantiate` before generating: until then `oxi_drbg_generate`,
 `oxi_drbg_reseed` and `oxi_drbg_strength_bits` return
 `Uninstantiated = 8`.

 Returns `NullPointer = 10` when `out` is NULL, and `Internal = 255`
 when the allocation fails, leaving `*out` unchanged in both cases.

 # Safety

 `out` must be NULL or valid for a write of one pointer.
 */
int oxi_hmac_drbg_sha256_new_rbg(OxiDrbg **out);

/*
 Construct an uninstantiated handle holding HMAC_DRBG with SHA-384.
 Otherwise as `oxi_hmac_drbg_sha256_new_rbg`.

 # Safety

 `out` must be NULL or valid for a write of one pointer.
 */
int oxi_hmac_drbg_sha384_new_rbg(OxiDrbg **out);

/*
 Construct an uninstantiated handle holding HMAC_DRBG with SHA-512.
 Otherwise as `oxi_hmac_drbg_sha256_new_rbg`.

 # Safety

 `out` must be NULL or valid for a write of one pointer.
 */
int oxi_hmac_drbg_sha512_new_rbg(OxiDrbg **out);

/*
 Construct an uninstantiated handle holding Hash_DRBG with SHA-256.
 Otherwise as `oxi_hmac_drbg_sha256_new_rbg`.

 # Safety

 `out` must be NULL or valid for a write of one pointer.
 */
int oxi_hash_drbg_sha256_new_rbg(OxiDrbg **out);

/*
 Construct an uninstantiated handle holding Hash_DRBG with SHA-384.
 Otherwise as `oxi_hmac_drbg_sha256_new_rbg`.

 # Safety

 `out` must be NULL or valid for a write of one pointer.
 */
int oxi_hash_drbg_sha384_new_rbg(OxiDrbg **out);

/*
 Construct an uninstantiated handle holding Hash_DRBG with SHA-512.
 Otherwise as `oxi_hmac_drbg_sha256_new_rbg`.

 # Safety

 `out` must be NULL or valid for a write of one pointer.
 */
int oxi_hash_drbg_sha512_new_rbg(OxiDrbg **out);

/*
 Construct an uninstantiated handle holding CTR_DRBG with AES-128 and the
 derivation function. Otherwise as `oxi_hmac_drbg_sha256_new_rbg`.

 # Safety

 `out` must be NULL or valid for a write of one pointer.
 */
int oxi_ctr_drbg_aes128_new_rbg(OxiDrbg **out);

/*
 Construct an uninstantiated handle holding CTR_DRBG with AES-192 and the
 derivation function. Otherwise as `oxi_hmac_drbg_sha256_new_rbg`.

 # Safety

 `out` must be NULL or valid for a write of one pointer.
 */
int oxi_ctr_drbg_aes192_new_rbg(OxiDrbg **out);

/*
 Construct an uninstantiated handle holding CTR_DRBG with AES-256 and the
 derivation function. Otherwise as `oxi_hmac_drbg_sha256_new_rbg`.

 # Safety

 `out` must be NULL or valid for a write of one pointer.
 */
int oxi_ctr_drbg_aes256_new_rbg(OxiDrbg **out);

/*
 Instantiate the handle's DRBG from the module's seed path, with an
 optional personalization string, replacing any earlier instantiation.

 `perso` may be NULL when `perso_len` is 0. A personalization string
 longer than the DRBG accepts returns `InvalidInput = 5` before any draw
 and leaves the handle as it was, a handle inherited across fork
 included. The earlier state is zeroized before the draw. A failed draw returns
 `Busy = 32` (retry after a pause) or `EntropyUnavailable = 33` and leaves
 the handle uninstantiated: generate, reseed and
 [`oxi_drbg_strength_bits`] return `Uninstantiated = 8` until it is
 instantiated.

 On a handle inherited across fork, this is the call that makes it usable
 in the child, including a handle a thread of the parent was instantiating
 for the first time at the fork. Exactly one thread of the child takes the
 handle over: it takes the hold, which a thread of the parent may have
 held at the fork, resets the parent's DRBG instance, instantiates afresh
 and records the child's process id. Every other thread calling on the handle meanwhile
 returns `Busy = 32`. If that instantiation fails, the handle holds no
 state from the parent and returns `Uninstantiated = 8` until it is
 instantiated.

 The checks every function makes first are listed at [`OxiDrbg`].

 # Safety

 `h` must be NULL or a live handle from a `_new_rbg` function. A non-NULL
 `perso` must be valid for reads of `perso_len` bytes.
 */
int oxi_drbg_instantiate(OxiDrbg *h, const uint8_t *perso, uintptr_t perso_len);

/*
 Reseed the handle's DRBG from the module's seed path, with optional
 additional input.

 `additional` may be NULL when `additional_len` is 0. Additional input
 longer than the DRBG accepts returns `InvalidInput = 5` before any draw.
 A failed draw returns `Busy = 32` (retry after a pause) or
 `EntropyUnavailable = 33`. The checks every function makes first are
 listed at [`OxiDrbg`].

 # Safety

 `h` must be NULL or a live handle from a `_new_rbg` function. A non-NULL
 `additional` must be valid for reads of `additional_len` bytes.
 */
int oxi_drbg_reseed(OxiDrbg *h, const uint8_t *additional, uintptr_t additional_len);

/*
 Fill `out` with `out_len` bytes from the handle's DRBG, with optional
 additional input.

 `additional` may be NULL when `additional_len` is 0; additional input
 longer than the DRBG accepts from a reseed returns `InvalidInput = 5`.
 A request above 65536 bytes returns `OutputTooLong = 12`. A handle that
 has produced 2^17 bits since it was last seeded, or reaches its reseed
 interval, reseeds itself from the seed path first, and a failed draw
 then returns `Busy = 32` or `EntropyUnavailable = 33`.
 `out` is written only on success, and must not overlap `additional`.
 The checks every function makes first are listed at [`OxiDrbg`].

 # Safety

 `h` must be NULL or a live handle from a `_new_rbg` function. `out` must
 be NULL or valid for writes of `out_len` bytes. A non-NULL `additional`
 must be valid for reads of `additional_len` bytes.
 */
int oxi_drbg_generate(OxiDrbg *h,
                      const uint8_t *additional,
                      uintptr_t additional_len,
                      uint8_t *out,
                      uintptr_t out_len);

/*
 Write the security strength, in bits, of the handle's DRBG to `*out`.

 Returns `Uninstantiated = 8` for a handle with no current instantiation.
 The checks every function makes first are listed at [`OxiDrbg`].

 # Safety

 `h` must be NULL or a live handle from a `_new_rbg` function. `out` must
 be NULL or valid for a write of one `uint32_t`.
 */
int oxi_drbg_strength_bits(const OxiDrbg *h, uint32_t *out);

/*
 Free a handle. NULL is a no-op.

 The held DRBG's key material is zeroized, then every byte of the handle,
 before its memory is released. Freeing a handle another thread is using,
 or freeing one twice, is undefined behaviour.

 # Safety

 `h` must be NULL or a live handle from a `_new_rbg` function that no
 other thread is using.
 */
void oxi_drbg_free(OxiDrbg *h);

/*
 Run the entropy source's on-demand test on the module's seed path.

 On the jitter path this runs the source's SP 800-90B on-demand health
 tests; on the operating-system path it performs one fill. The first call
 in a process decides the seed path, as the first draw does.

 Returns `Ok = 0`, `NotOperational = 1`, `Busy = 32` (retry after a
 pause) or `EntropyUnavailable = 33` (the test failed and the module has
 entered its error state). When `label_out` is not NULL, on `0` and `33`
 it is set to a static NUL-terminated label naming the seed path: on `0`
 the path just tested; on `33` the path the process has decided, or
 `undecided` when no draw has decided it. The string must not be freed.

 # Safety

 `label_out` must be NULL or valid for a write of one pointer.
 */
int oxi_entropy_on_demand_test(const char **label_out);

/*
 Verify an RSASSA-PKCS#1-v1.5 signature with a 2048-bit RSA public
 key, SHA-384 hash (FIPS 186-5 §5.4 / RFC 8017 §8.2).

 Reads exactly 256 bytes from `n_ptr` (modulus, big-endian), takes the
 public exponent `e` as a `uint64_t`, reads `msg_len` bytes from
 `msg_ptr`, and reads exactly 256 bytes from `sig_ptr`.

 Returns the first of, in this order:
 - `NullPointer = 10`: `n_ptr` or `sig_ptr` is NULL.
 - `InvalidInput = 5`: `msg_ptr` is NULL with a non-zero `msg_len`,
   `msg_len` exceeds `SIZE_MAX / 2`, or a range runs past the end of the
   address space.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit RSA-2048
   PKCS#1 v1.5 verification with SHA-384.
 - `NotOperational = 1`: the module leaves the operational state during
   the verification, whichever answer it was.
 - `InvalidInput = 5`: the modulus is even or its top bit is clear, `e` is
   even or below 65537, or the signature is not below the modulus.
 - `TagMismatch = 22`: the signature does not verify.
 - `Ok = 0`: the signature is valid.

 # Safety

 `n_ptr` and `sig_ptr` must each be NULL or valid for reads of the length
 above, and `msg_ptr` NULL or valid for reads of `msg_len` bytes. No other
 thread may write any of the three during the call.
 */
int oxi_rsa_pkcs1_v15_verify_2048_sha384(const uint8_t *n_ptr,
                                         uint64_t e,
                                         const uint8_t *msg_ptr,
                                         uintptr_t msg_len,
                                         const uint8_t *sig_ptr);

/*
 Verify an RSASSA-PKCS#1-v1.5 signature with a 2048-bit RSA public
 key, SHA-512 hash (FIPS 186-5 §5.4 / RFC 8017 §8.2).

 Reads exactly 256 bytes from `n_ptr` (modulus, big-endian), takes the
 public exponent `e` as a `uint64_t`, reads `msg_len` bytes from
 `msg_ptr`, and reads exactly 256 bytes from `sig_ptr`.

 Returns the first of, in this order:
 - `NullPointer = 10`: `n_ptr` or `sig_ptr` is NULL.
 - `InvalidInput = 5`: `msg_ptr` is NULL with a non-zero `msg_len`,
   `msg_len` exceeds `SIZE_MAX / 2`, or a range runs past the end of the
   address space.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit RSA-2048
   PKCS#1 v1.5 verification with SHA-512.
 - `NotOperational = 1`: the module leaves the operational state during
   the verification, whichever answer it was.
 - `InvalidInput = 5`: the modulus is even or its top bit is clear, `e` is
   even or below 65537, or the signature is not below the modulus.
 - `TagMismatch = 22`: the signature does not verify.
 - `Ok = 0`: the signature is valid.

 # Safety

 `n_ptr` and `sig_ptr` must each be NULL or valid for reads of the length
 above, and `msg_ptr` NULL or valid for reads of `msg_len` bytes. No other
 thread may write any of the three during the call.
 */
int oxi_rsa_pkcs1_v15_verify_2048_sha512(const uint8_t *n_ptr,
                                         uint64_t e,
                                         const uint8_t *msg_ptr,
                                         uintptr_t msg_len,
                                         const uint8_t *sig_ptr);

/*
 Verify an RSASSA-PSS signature with a 2048-bit RSA public key,
 SHA-384 as both message hash and MGF1 hash, salt length 48 bytes
 (FIPS 186-5 §5.4 / RFC 8017 §8.1).

 Reads exactly 256 bytes from `n_ptr` (modulus, big-endian), takes the
 public exponent `e` as a `uint64_t`, reads `msg_len` bytes from
 `msg_ptr`, and reads exactly 256 bytes from `sig_ptr`.

 Returns the first of, in this order:
 - `NullPointer = 10`: `n_ptr` or `sig_ptr` is NULL.
 - `InvalidInput = 5`: `msg_ptr` is NULL with a non-zero `msg_len`,
   `msg_len` exceeds `SIZE_MAX / 2`, or a range runs past the end of the
   address space.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit RSA-2048
   PSS verification with SHA-384.
 - `NotOperational = 1`: the module leaves the operational state during
   the verification, whichever answer it was.
 - `InvalidInput = 5`: the modulus is even or its top bit is clear, `e` is
   even or below 65537, or the signature is not below the modulus.
 - `TagMismatch = 22`: the signature does not verify.
 - `Ok = 0`: the signature is valid.

 # Safety

 `n_ptr` and `sig_ptr` must each be NULL or valid for reads of the length
 above, and `msg_ptr` NULL or valid for reads of `msg_len` bytes. No other
 thread may write any of the three during the call.
 */
int oxi_rsa_pss_verify_2048_sha384(const uint8_t *n_ptr,
                                   uint64_t e,
                                   const uint8_t *msg_ptr,
                                   uintptr_t msg_len,
                                   const uint8_t *sig_ptr);

/*
 Verify an RSASSA-PSS signature with a 2048-bit RSA public key,
 SHA-512 as both message hash and MGF1 hash, salt length 64 bytes
 (FIPS 186-5 §5.4 / RFC 8017 §8.1).

 Reads exactly 256 bytes from `n_ptr` (modulus, big-endian), takes the
 public exponent `e` as a `uint64_t`, reads `msg_len` bytes from
 `msg_ptr`, and reads exactly 256 bytes from `sig_ptr`.

 Returns the first of, in this order:
 - `NullPointer = 10`: `n_ptr` or `sig_ptr` is NULL.
 - `InvalidInput = 5`: `msg_ptr` is NULL with a non-zero `msg_len`,
   `msg_len` exceeds `SIZE_MAX / 2`, or a range runs past the end of the
   address space.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit RSA-2048
   PSS verification with SHA-512.
 - `NotOperational = 1`: the module leaves the operational state during
   the verification, whichever answer it was.
 - `InvalidInput = 5`: the modulus is even or its top bit is clear, `e` is
   even or below 65537, or the signature is not below the modulus.
 - `TagMismatch = 22`: the signature does not verify.
 - `Ok = 0`: the signature is valid.

 # Safety

 `n_ptr` and `sig_ptr` must each be NULL or valid for reads of the length
 above, and `msg_ptr` NULL or valid for reads of `msg_len` bytes. No other
 thread may write any of the three during the call.
 */
int oxi_rsa_pss_verify_2048_sha512(const uint8_t *n_ptr,
                                   uint64_t e,
                                   const uint8_t *msg_ptr,
                                   uintptr_t msg_len,
                                   const uint8_t *sig_ptr);

/*
 Verify an RSASSA-PKCS#1-v1.5 signature with a 3072-bit RSA public
 key, SHA-384 hash (FIPS 186-5 §5.4 / RFC 8017 §8.2).

 Reads exactly 384 bytes from `n_ptr` (modulus, big-endian), takes the
 public exponent `e` as a `uint64_t`, reads `msg_len` bytes from
 `msg_ptr`, and reads exactly 384 bytes from `sig_ptr`.

 Returns the first of, in this order:
 - `NullPointer = 10`: `n_ptr` or `sig_ptr` is NULL.
 - `InvalidInput = 5`: `msg_ptr` is NULL with a non-zero `msg_len`,
   `msg_len` exceeds `SIZE_MAX / 2`, or a range runs past the end of the
   address space.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit RSA-3072
   PKCS#1 v1.5 verification with SHA-384.
 - `NotOperational = 1`: the module leaves the operational state during
   the verification, whichever answer it was.
 - `InvalidInput = 5`: the modulus is even or its top bit is clear, `e` is
   even or below 65537, or the signature is not below the modulus.
 - `TagMismatch = 22`: the signature does not verify.
 - `Ok = 0`: the signature is valid.

 # Safety

 `n_ptr` and `sig_ptr` must each be NULL or valid for reads of the length
 above, and `msg_ptr` NULL or valid for reads of `msg_len` bytes. No other
 thread may write any of the three during the call.
 */
int oxi_rsa_pkcs1_v15_verify_3072_sha384(const uint8_t *n_ptr,
                                         uint64_t e,
                                         const uint8_t *msg_ptr,
                                         uintptr_t msg_len,
                                         const uint8_t *sig_ptr);

/*
 Verify an RSASSA-PKCS#1-v1.5 signature with a 3072-bit RSA public
 key, SHA-512 hash (FIPS 186-5 §5.4 / RFC 8017 §8.2).

 Reads exactly 384 bytes from `n_ptr` (modulus, big-endian), takes the
 public exponent `e` as a `uint64_t`, reads `msg_len` bytes from
 `msg_ptr`, and reads exactly 384 bytes from `sig_ptr`.

 Returns the first of, in this order:
 - `NullPointer = 10`: `n_ptr` or `sig_ptr` is NULL.
 - `InvalidInput = 5`: `msg_ptr` is NULL with a non-zero `msg_len`,
   `msg_len` exceeds `SIZE_MAX / 2`, or a range runs past the end of the
   address space.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit RSA-3072
   PKCS#1 v1.5 verification with SHA-512.
 - `NotOperational = 1`: the module leaves the operational state during
   the verification, whichever answer it was.
 - `InvalidInput = 5`: the modulus is even or its top bit is clear, `e` is
   even or below 65537, or the signature is not below the modulus.
 - `TagMismatch = 22`: the signature does not verify.
 - `Ok = 0`: the signature is valid.

 # Safety

 `n_ptr` and `sig_ptr` must each be NULL or valid for reads of the length
 above, and `msg_ptr` NULL or valid for reads of `msg_len` bytes. No other
 thread may write any of the three during the call.
 */
int oxi_rsa_pkcs1_v15_verify_3072_sha512(const uint8_t *n_ptr,
                                         uint64_t e,
                                         const uint8_t *msg_ptr,
                                         uintptr_t msg_len,
                                         const uint8_t *sig_ptr);

/*
 Verify an RSASSA-PSS signature with a 3072-bit RSA public key,
 SHA-384 as both message hash and MGF1 hash, salt length 48 bytes
 (FIPS 186-5 §5.4 / RFC 8017 §8.1).

 Reads exactly 384 bytes from `n_ptr` (modulus, big-endian), takes the
 public exponent `e` as a `uint64_t`, reads `msg_len` bytes from
 `msg_ptr`, and reads exactly 384 bytes from `sig_ptr`.

 Returns the first of, in this order:
 - `NullPointer = 10`: `n_ptr` or `sig_ptr` is NULL.
 - `InvalidInput = 5`: `msg_ptr` is NULL with a non-zero `msg_len`,
   `msg_len` exceeds `SIZE_MAX / 2`, or a range runs past the end of the
   address space.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit RSA-3072
   PSS verification with SHA-384.
 - `NotOperational = 1`: the module leaves the operational state during
   the verification, whichever answer it was.
 - `InvalidInput = 5`: the modulus is even or its top bit is clear, `e` is
   even or below 65537, or the signature is not below the modulus.
 - `TagMismatch = 22`: the signature does not verify.
 - `Ok = 0`: the signature is valid.

 # Safety

 `n_ptr` and `sig_ptr` must each be NULL or valid for reads of the length
 above, and `msg_ptr` NULL or valid for reads of `msg_len` bytes. No other
 thread may write any of the three during the call.
 */
int oxi_rsa_pss_verify_3072_sha384(const uint8_t *n_ptr,
                                   uint64_t e,
                                   const uint8_t *msg_ptr,
                                   uintptr_t msg_len,
                                   const uint8_t *sig_ptr);

/*
 Verify an RSASSA-PSS signature with a 3072-bit RSA public key,
 SHA-512 as both message hash and MGF1 hash, salt length 64 bytes
 (FIPS 186-5 §5.4 / RFC 8017 §8.1).

 Reads exactly 384 bytes from `n_ptr` (modulus, big-endian), takes the
 public exponent `e` as a `uint64_t`, reads `msg_len` bytes from
 `msg_ptr`, and reads exactly 384 bytes from `sig_ptr`.

 Returns the first of, in this order:
 - `NullPointer = 10`: `n_ptr` or `sig_ptr` is NULL.
 - `InvalidInput = 5`: `msg_ptr` is NULL with a non-zero `msg_len`,
   `msg_len` exceeds `SIZE_MAX / 2`, or a range runs past the end of the
   address space.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit RSA-3072
   PSS verification with SHA-512.
 - `NotOperational = 1`: the module leaves the operational state during
   the verification, whichever answer it was.
 - `InvalidInput = 5`: the modulus is even or its top bit is clear, `e` is
   even or below 65537, or the signature is not below the modulus.
 - `TagMismatch = 22`: the signature does not verify.
 - `Ok = 0`: the signature is valid.

 # Safety

 `n_ptr` and `sig_ptr` must each be NULL or valid for reads of the length
 above, and `msg_ptr` NULL or valid for reads of `msg_len` bytes. No other
 thread may write any of the three during the call.
 */
int oxi_rsa_pss_verify_3072_sha512(const uint8_t *n_ptr,
                                   uint64_t e,
                                   const uint8_t *msg_ptr,
                                   uintptr_t msg_len,
                                   const uint8_t *sig_ptr);

/*
 Verify an RSASSA-PKCS#1-v1.5 signature with a 4096-bit RSA public
 key, SHA-384 hash (FIPS 186-5 §5.4 / RFC 8017 §8.2).

 Reads exactly 512 bytes from `n_ptr` (modulus, big-endian), takes the
 public exponent `e` as a `uint64_t`, reads `msg_len` bytes from
 `msg_ptr`, and reads exactly 512 bytes from `sig_ptr`.

 Returns the first of, in this order:
 - `NullPointer = 10`: `n_ptr` or `sig_ptr` is NULL.
 - `InvalidInput = 5`: `msg_ptr` is NULL with a non-zero `msg_len`,
   `msg_len` exceeds `SIZE_MAX / 2`, or a range runs past the end of the
   address space.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit RSA-4096
   PKCS#1 v1.5 verification with SHA-384.
 - `NotOperational = 1`: the module leaves the operational state during
   the verification, whichever answer it was.
 - `InvalidInput = 5`: the modulus is even or its top bit is clear, `e` is
   even or below 65537, or the signature is not below the modulus.
 - `TagMismatch = 22`: the signature does not verify.
 - `Ok = 0`: the signature is valid.

 # Safety

 `n_ptr` and `sig_ptr` must each be NULL or valid for reads of the length
 above, and `msg_ptr` NULL or valid for reads of `msg_len` bytes. No other
 thread may write any of the three during the call.
 */
int oxi_rsa_pkcs1_v15_verify_4096_sha384(const uint8_t *n_ptr,
                                         uint64_t e,
                                         const uint8_t *msg_ptr,
                                         uintptr_t msg_len,
                                         const uint8_t *sig_ptr);

/*
 Verify an RSASSA-PKCS#1-v1.5 signature with a 4096-bit RSA public
 key, SHA-512 hash (FIPS 186-5 §5.4 / RFC 8017 §8.2).

 Reads exactly 512 bytes from `n_ptr` (modulus, big-endian), takes the
 public exponent `e` as a `uint64_t`, reads `msg_len` bytes from
 `msg_ptr`, and reads exactly 512 bytes from `sig_ptr`.

 Returns the first of, in this order:
 - `NullPointer = 10`: `n_ptr` or `sig_ptr` is NULL.
 - `InvalidInput = 5`: `msg_ptr` is NULL with a non-zero `msg_len`,
   `msg_len` exceeds `SIZE_MAX / 2`, or a range runs past the end of the
   address space.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit RSA-4096
   PKCS#1 v1.5 verification with SHA-512.
 - `NotOperational = 1`: the module leaves the operational state during
   the verification, whichever answer it was.
 - `InvalidInput = 5`: the modulus is even or its top bit is clear, `e` is
   even or below 65537, or the signature is not below the modulus.
 - `TagMismatch = 22`: the signature does not verify.
 - `Ok = 0`: the signature is valid.

 # Safety

 `n_ptr` and `sig_ptr` must each be NULL or valid for reads of the length
 above, and `msg_ptr` NULL or valid for reads of `msg_len` bytes. No other
 thread may write any of the three during the call.
 */
int oxi_rsa_pkcs1_v15_verify_4096_sha512(const uint8_t *n_ptr,
                                         uint64_t e,
                                         const uint8_t *msg_ptr,
                                         uintptr_t msg_len,
                                         const uint8_t *sig_ptr);

/*
 Verify an RSASSA-PSS signature with a 4096-bit RSA public key,
 SHA-384 as both message hash and MGF1 hash, salt length 48 bytes
 (FIPS 186-5 §5.4 / RFC 8017 §8.1).

 Reads exactly 512 bytes from `n_ptr` (modulus, big-endian), takes the
 public exponent `e` as a `uint64_t`, reads `msg_len` bytes from
 `msg_ptr`, and reads exactly 512 bytes from `sig_ptr`.

 Returns the first of, in this order:
 - `NullPointer = 10`: `n_ptr` or `sig_ptr` is NULL.
 - `InvalidInput = 5`: `msg_ptr` is NULL with a non-zero `msg_len`,
   `msg_len` exceeds `SIZE_MAX / 2`, or a range runs past the end of the
   address space.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit RSA-4096
   PSS verification with SHA-384.
 - `NotOperational = 1`: the module leaves the operational state during
   the verification, whichever answer it was.
 - `InvalidInput = 5`: the modulus is even or its top bit is clear, `e` is
   even or below 65537, or the signature is not below the modulus.
 - `TagMismatch = 22`: the signature does not verify.
 - `Ok = 0`: the signature is valid.

 # Safety

 `n_ptr` and `sig_ptr` must each be NULL or valid for reads of the length
 above, and `msg_ptr` NULL or valid for reads of `msg_len` bytes. No other
 thread may write any of the three during the call.
 */
int oxi_rsa_pss_verify_4096_sha384(const uint8_t *n_ptr,
                                   uint64_t e,
                                   const uint8_t *msg_ptr,
                                   uintptr_t msg_len,
                                   const uint8_t *sig_ptr);

/*
 Verify an RSASSA-PSS signature with a 4096-bit RSA public key,
 SHA-512 as both message hash and MGF1 hash, salt length 64 bytes
 (FIPS 186-5 §5.4 / RFC 8017 §8.1).

 Reads exactly 512 bytes from `n_ptr` (modulus, big-endian), takes the
 public exponent `e` as a `uint64_t`, reads `msg_len` bytes from
 `msg_ptr`, and reads exactly 512 bytes from `sig_ptr`.

 Returns the first of, in this order:
 - `NullPointer = 10`: `n_ptr` or `sig_ptr` is NULL.
 - `InvalidInput = 5`: `msg_ptr` is NULL with a non-zero `msg_len`,
   `msg_len` exceeds `SIZE_MAX / 2`, or a range runs past the end of the
   address space.
 - `NotOperational = 1`: the module is not operational.
 - `AlgorithmRestricted = 6`: the active profile does not admit RSA-4096
   PSS verification with SHA-512.
 - `NotOperational = 1`: the module leaves the operational state during
   the verification, whichever answer it was.
 - `InvalidInput = 5`: the modulus is even or its top bit is clear, `e` is
   even or below 65537, or the signature is not below the modulus.
 - `TagMismatch = 22`: the signature does not verify.
 - `Ok = 0`: the signature is valid.

 # Safety

 `n_ptr` and `sig_ptr` must each be NULL or valid for reads of the length
 above, and `msg_ptr` NULL or valid for reads of `msg_len` bytes. No other
 thread may write any of the three during the call.
 */
int oxi_rsa_pss_verify_4096_sha512(const uint8_t *n_ptr,
                                   uint64_t e,
                                   const uint8_t *msg_ptr,
                                   uintptr_t msg_len,
                                   const uint8_t *sig_ptr);

/*
 Compare two secret byte strings of `len` bytes each, such as a received
 MAC and the expected one.

 The bytes are compared without an exit at the first difference. The
 lengths of the two strings are not hidden. Strings of different lengths
 are unequal, and a caller that holds two such strings rejects them
 without this call. A `len` of 0 compares two empty strings, which are
 equal. The function writes nothing, so the two ranges may overlap or be
 the same range.

 The comparison is not an approved security function, and every algorithm
 profile offers it. A caller that treats every code but `0` as a rejection
 is correct under every outcome.

 Returns the first of, in this order:
 - `NullPointer = 10`: `a` or `b` is NULL, whatever `len` is.
 - `InvalidInput = 5`: `len` exceeds `SIZE_MAX / 2`, or a range runs past
   the end of the address space.
 - `NotOperational = 1`: the module is not operational. Nothing is
   compared.
 - `NotOperational = 1`: the module leaves the operational state while the
   strings are compared, whichever answer it was.
 - `Ok = 0`: the strings are equal.
 - `TagMismatch = 22`: the strings differ.

 # Safety

 `a` and `b` must each be NULL or valid for reads of `len` bytes, and no
 other thread may write either range during the call.
 */
int oxi_secret_eq(const uint8_t *a, const uint8_t *b, uintptr_t len);

#ifdef __cplusplus
}  // extern "C"
#endif  // __cplusplus

#endif  /* OXICRYPT_H */
