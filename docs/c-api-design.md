# oxicrypt C API Design Document

**Status:** Foundation implemented (2026-04-29). The C ABI shim is live in
`crates/oxicrypt-ffi/` with the design described below realised through
two staged PRs:

- **Phase 1** (PR #6, merged 2026-04-29) — build infrastructure (`cdylib` +
  `staticlib` targets, `cbindgen` build-dep, generated header committed),
  `OxiResult` discriminant-banded error enum with exhaustive
  `From<oxicrypt_module::Error>` and `From<oxicrypt_aes::ModeError>` mappings.
- **Phase 2** (PR #7, this chunk) — `OxiHandle<T>` consumed-sentinel for
  safe-no-op-after-finalize lifecycle, symbol rename `oxicrypt_*` → `oxi_*`,
  single-function `oxi_init(int profile)` (F3) with distinct
  `OxiResult::InvalidInput` for unknown profile codes (F4),
  `oxi_is_operational` state query, AES-GCM exposure through an
  opaque key handle (F4 distinct `OxiResult::TagMismatch`,
  F5 NULL-safe `_free`, F9 NULL-AAD-with-len-0 allowed),
  `oxicrypt-integrity-sign` extended for multi-target signing (F8 per-binary
  integrity slots in cdylib + staticlib), C integration test harness
  (McGrew/Viega Case 15 + tag-tamper + handle lifecycle, 6 test runs
  spanning both link modes).

The header sketch below is an excerpt of the generated header,
`crates/oxicrypt-ffi/include/oxicrypt.h`, which is authoritative.

**Boundary note:** The C FFI shim resides *outside* the FIPS 140-3 module
boundary, as does everything built on top of it. It is thin glue that calls
the same Rust functions exercised by the ACVP harness, which are the ones
inside the boundary. Security Policy §1 states the boundary membership;
`doc-guard` asserts the crate set against it.

## Design principles

1. **Flat C ABI.** No C++ name mangling, no templates, no exceptions.
   Every function is `extern "C"` with `#[no_mangle]`.

2. **Opaque handles.** Hash, HMAC and SHAKE states, AES keys, ECDH, ECDSA
   and RSA private keys, and DRBG state are exposed as opaque pointers. The
   caller never sees the struct layout. This lets the Rust side evolve
   internals without breaking ABI.

3. **Explicit ownership.** Every function that returns a handle has a
   corresponding `_free`. The caller owns the handle and must free it,
   except an ECDH key handle that a shared-secret call has consumed.

4. **Error codes, not exceptions.** A service function returns its status
   as an `int` holding an `OxiResult` discriminant, `0` for success. The
   queries return a value instead: `oxi_abi_version` the ABI number,
   `oxi_active_profile` the profile, `oxi_active_acceleration` the
   acceleration setting, `oxi_implementation_count` the length of the
   implementation list, `oxi_is_operational` 1 or 0, and
   `oxi_integrity_status` the integrity test's status indicator. The
   `_free` functions return nothing, and `lama_manifest` returns a string. On error, output
   parameters are untouched, except where a function's comment states
   that it zeroes an output it had already written. The ECDH shared-secret
   functions also set the caller's key pointer to NULL on an error, once
   they have accepted the handle.

5. **No global state leaks.** Module initialization is explicit.
   The caller controls when KATs run.

6. **Buffer conventions.** Output buffers are caller-allocated. A
   variable-length output takes a length parameter; a fixed-size output,
   such as a digest, key or signature, takes none, and its size is stated
   in the function's comment. Handles are allocated by the library and
   released only by their `_free` function.

## Header: `oxicrypt.h`

```c
#ifndef OXICRYPT_H
#define OXICRYPT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Every block uses the generated header's types: int for a status, which
 * holds an OxiResult discriminant, and uintptr_t for a length.
 */

/* ── Status codes ─────────────────────────────────────────────────── */

typedef enum {
  OXI_RESULT_OK = 0,
  OXI_RESULT_NOT_OPERATIONAL = 1,
  OXI_RESULT_SELF_TEST_FAILED = 2,
  OXI_RESULT_CONDITIONAL_TEST_FAILED = 3,
  OXI_RESULT_ALREADY_INITIALIZED = 4,
  OXI_RESULT_INVALID_INPUT = 5,
  OXI_RESULT_ALGORITHM_RESTRICTED = 6,
  OXI_RESULT_NOT_IMPLEMENTED = 7,
  OXI_RESULT_UNINSTANTIATED = 8,
  OXI_RESULT_RESEED_REQUIRED = 9,
  OXI_RESULT_NULL_POINTER = 10,
  OXI_RESULT_BUFFER_TOO_SMALL = 11,
  OXI_RESULT_OUTPUT_TOO_LONG = 12,
  OXI_RESULT_NOT_BLOCK_ALIGNED = 20,
  OXI_RESULT_INVALID_IV_LENGTH = 21,
  OXI_RESULT_TAG_MISMATCH = 22,
  OXI_RESULT_LENGTH_MISMATCH = 23,
  OXI_RESULT_INVALID_NONCE_LENGTH = 24,
  OXI_RESULT_INVALID_TAG_LENGTH = 25,
  OXI_RESULT_INVALID_PAYLOAD_LENGTH = 26,
  OXI_RESULT_INVALID_AAD_LENGTH = 27,
  OXI_RESULT_INTEGRITY_UNVERIFIED = 28,
  OXI_RESULT_ENTROPY_INPUT_TOO_SHORT = 29,
  OXI_RESULT_NONCE_TOO_SHORT = 30,
  OXI_RESULT_RBG_TOO_WEAK = 31,
  OXI_RESULT_BUSY = 32,
  OXI_RESULT_ENTROPY_UNAVAILABLE = 33,
  OXI_RESULT_KEY_EXHAUSTED = 34,
  OXI_RESULT_RBG_OUTPUT_REJECTED = 35,
  OXI_RESULT_INTERNAL = 255,
} OxiResult;

/* ── Module lifecycle ─────────────────────────────────────────────── */

/*
 * Initialize the module under an algorithm profile (0 Unrestricted,
 * 1 CNSA 2.0, 2 CNSA 1.0, 3 Migration), running the power-up self-tests.
 * Must be called before any cryptographic oxi_* function. An unknown profile
 * returns InvalidInput = 5 without initializing; a failing self-test,
 * the integrity test included, returns SelfTestFailed = 2 and leaves the
 * module in its error state. The first call's outcome is authoritative:
 * a later call runs no self-test and returns 0 if the first succeeded
 * and NotOperational = 1 if it failed.
 */
int oxi_init(int profile);

/*
 * oxi_init with the acceleration setting, 0 off or 1 on; oxi_init passes 0.
 * Any other setting returns InvalidInput = 5 without initializing. As with
 * the profile, the first call fixes the setting for the process.
 */
int oxi_init_accel(int profile, int acceleration);

/* The profile the first successful initialization selected. */
int oxi_active_profile(void);

/* The acceleration setting in force; 0 before a successful initialization. */
int oxi_active_acceleration(void);

/*
 * The implementations of the operations that have more than one: how many
 * the library lists, and the operation, name and status (0 not tested,
 * 1 tested, 2 the one the operation runs) of each.
 */
uintptr_t oxi_implementation_count(void);
int oxi_implementation_info(uintptr_t index, const char **algorithm,
                            const char **name, int *status);

/* Returns 1 if the module is operational, 0 otherwise. */
int oxi_is_operational(void);

/*
 * Compares two secret strings of len bytes without an exit at the first
 * difference: 0 when they are equal, TagMismatch = 22 when they differ. The
 * lengths of the two strings are not hidden. Not a security function.
 */
int oxi_secret_eq(const uint8_t *a, const uint8_t *b, uintptr_t len);

/* ── Hashing ──────────────────────────────────────────────────────── */

/*
 * One-shot digests; out takes the digest's fixed size. The header also
 * declares oxi_sha224, oxi_sha512_224, oxi_sha512_256, oxi_sha3_224,
 * oxi_sha3_384 and oxi_sha3_512.
 */
int oxi_sha256(const uint8_t *data_ptr, uintptr_t data_len, uint8_t *out);
int oxi_sha384(const uint8_t *data_ptr, uintptr_t data_len, uint8_t *out);
int oxi_sha512(const uint8_t *data_ptr, uintptr_t data_len, uint8_t *out);
int oxi_sha3_256(const uint8_t *data_ptr, uintptr_t data_len, uint8_t *out);

/*
 * A digest of a message that arrives in parts. Each of the ten digests has
 * a constructor, oxi_sha224_new to oxi_sha3_512_new, which fixes the
 * algorithm of the handle; the three functions below take any of them.
 * oxi_hash_finalize writes the digest and ends the handle, which then
 * accepts only oxi_hash_free. There is no reset.
 */
typedef struct OxiHash OxiHash;

int  oxi_sha256_new(OxiHash **out);
int  oxi_hash_update(OxiHash *h, const uint8_t *data_ptr, uintptr_t data_len);
int  oxi_hash_finalize(OxiHash *h, uint8_t *out, uintptr_t out_cap);
void oxi_hash_free(OxiHash *h);

/* ── SHAKE ────────────────────────────────────────────────────────── */

/*
 * One call writes 0 to 65,536 bytes of output; more in one request returns
 * OutputTooLong = 12. oxi_shake256 takes the same parameters.
 */
int oxi_shake128(const uint8_t *data_ptr, uintptr_t data_len, uint8_t *out, uintptr_t out_len);

/*
 * An OxiShake handle takes the message in parts and gives an output of any
 * length: the first oxi_shake_squeeze ends the message, and each call
 * writes the next out_len bytes, at most 65,536. oxi_shake256_new makes
 * the same handle for SHAKE256.
 */
typedef struct OxiShake OxiShake;

int  oxi_shake128_new(OxiShake **out);
int  oxi_shake_update(OxiShake *h, const uint8_t *data_ptr, uintptr_t data_len);
int  oxi_shake_squeeze(OxiShake *h, uint8_t *out, uintptr_t out_len);
void oxi_shake_free(OxiShake *h);

/* ── HMAC ─────────────────────────────────────────────────────────── */

/*
 * One-shot HMAC; out takes the tag's fixed size. A key under 14 or over
 * 65,536 bytes returns InvalidInput = 5. The header also declares
 * oxi_hmac_sha384, oxi_hmac_sha512 and oxi_hmac_sha3_224 to _512.
 */
int oxi_hmac_sha256(const uint8_t *key_ptr,
                    uintptr_t key_len,
                    const uint8_t *data_ptr,
                    uintptr_t data_len,
                    uint8_t *out);

/*
 * Checks a received MAC of 32 bytes: 0 when it is the HMAC of the data under
 * the key, TagMismatch = 22 when it is not. The library compares without an
 * exit at the first difference and does not return the MAC it computed. The
 * header also declares the function for each of the other six HMACs. For a
 * truncated MAC, compute the MAC, truncate it and call oxi_secret_eq.
 */
int oxi_hmac_sha256_verify(const uint8_t *key_ptr,
                           uintptr_t key_len,
                           const uint8_t *data_ptr,
                           uintptr_t data_len,
                           const uint8_t *mac);

/*
 * A MAC of a message that arrives in parts. Each of the seven HMACs has a
 * constructor, oxi_hmac_sha256_new to oxi_hmac_sha3_512_new. The handle
 * holds the keyed hash states and not the key, which the caller zeroizes.
 * oxi_hmac_finalize writes the whole MAC, and oxi_hmac_verify checks a
 * received one. Either ends the handle, which then accepts only
 * oxi_hmac_free. A mac_len that is not the MAC length returns
 * InvalidInput = 5 and leaves the handle as it was.
 */
typedef struct OxiHmac OxiHmac;

int  oxi_hmac_sha256_new(const uint8_t *key_ptr, uintptr_t key_len, OxiHmac **out);
int  oxi_hmac_update(OxiHmac *h, const uint8_t *data_ptr, uintptr_t data_len);
int  oxi_hmac_finalize(OxiHmac *h, uint8_t *mac_out, uintptr_t mac_cap);
int  oxi_hmac_verify(OxiHmac *h, const uint8_t *mac, uintptr_t mac_len);
void oxi_hmac_free(OxiHmac *h);

/*
 * The functions of OxiHash, OxiHmac and OxiShake refuse a handle of another
 * of these types, or an AES key handle, with InvalidInput = 5, and the
 * _free functions leave it live. A call that finds the handle in use by
 * another returns Busy = 32 and changes nothing. After a fork, parent and
 * child each continue the same message; a handle a thread of the parent was
 * using at the fork returns InvalidInput = 5 in the child, which frees it.
 */

/* ── AES ──────────────────────────────────────────────────────────── */

/*
 * One opaque key handle type per mode: OxiAesGcmKey, OxiAesCcmKey,
 * OxiAesCbcKey, OxiAesCtrKey, OxiAesXtsKey, OxiAesKwKey (KW and KWP,
 * forward and inverse cipher) and OxiAesCmacKey. Each is built from 16, 24
 * or 32 key bytes, or for OxiAesXtsKey from the 32 or 64 of its two keys,
 * by its mode's _key_new and released by its mode's _key_free; a handle
 * passed to another mode's function returns InvalidInput = 5. The records of
 * TLS have two more types, shown after AES-GCM. The header declares the 50
 * oxi_aes_* functions.
 */
typedef struct OxiAesGcmKey OxiAesGcmKey;

int  oxi_aes_gcm_key_new(const uint8_t *key, uintptr_t key_len, OxiAesGcmKey **out);
void oxi_aes_gcm_key_free(OxiAesGcmKey *key);

/*
 * oxi_aes_gcm_key_new builds a key with a limit of 2^32 encryptions.
 * oxi_aes_gcm_key_new_with_limit takes a smaller share, from 1 to 2^32,
 * and oxi_aes_gcm_key_new_with_count preloads the count earlier instances
 * of the same key bytes used.
 */
typedef struct OxiDrbg OxiDrbg;

/*
 * AES-GCM authenticated encryption under a 96-bit IV the module draws from
 * the caller's DRBG handle and writes to iv_out (SP 800-38D §8.2.2). A key
 * that has reached its limit of encryptions returns KeyExhausted = 34.
 */
int oxi_aes_gcm_seal(const OxiAesGcmKey *key,
                     OxiDrbg *drbg,
                     const uint8_t *aad, uintptr_t aad_len,
                     const uint8_t *plaintext, uintptr_t pt_len,
                     uint8_t *ciphertext,
                     uint8_t *iv_out,
                     uint8_t *tag_out);

/*
 * AES-GCM authenticated decryption. A tag that does not verify returns
 * TagMismatch = 22, and the plaintext is written only on success.
 */
int oxi_aes_gcm_open(const OxiAesGcmKey *key,
                     const uint8_t *iv,
                     const uint8_t *aad, uintptr_t aad_len,
                     const uint8_t *ciphertext, uintptr_t ct_len,
                     const uint8_t *tag,
                     uint8_t *plaintext);

/*
 * An AES-GCM key for the records of one direction of a TLS connection:
 * OxiAesTls13Key, and OxiAesTls12Key with the same functions but the padding
 * and skip_bytes, and a 4-byte salt for the 12-byte IV value. The constructor
 * fixes the direction. The handle holds the sequence number and makes the IV
 * of every record it seals from it. An open of TLS 1.2 reads 8 bytes of the
 * IV from the record. No function takes the IV of a record, and none sets or
 * returns the number. A seal or an open changes the handle, which serves one
 * call at a time: a second one returns Busy = 32 and changes nothing. A key
 * that has sealed 23,726,566 records, or that a failure has closed, returns
 * KeyExhausted = 34. The process that built the handle is the only one that
 * can use it.
 */
typedef struct OxiAesTls13Key OxiAesTls13Key;

int  oxi_aes_tls13_seal_key_new(const uint8_t *key, uintptr_t key_len,
                                const uint8_t *iv, OxiAesTls13Key **out);
int  oxi_aes_tls13_open_key_new(const uint8_t *key, uintptr_t key_len,
                                const uint8_t *iv, uint64_t skip_bytes,
                                OxiAesTls13Key **out);
void oxi_aes_tls13_key_free(OxiAesTls13Key *k);
int  oxi_aes_tls13_key_records_left(OxiAesTls13Key *k, uint64_t *out);

/*
 * One whole record a call, header and tag included. An open writes the
 * content, its type and its length once the tag has verified. The first tag
 * that does not verify returns TagMismatch = 22 and closes the key, but for
 * one that skips rejected early data.
 */
int oxi_aes_tls13_seal(OxiAesTls13Key *k,
                       uint8_t content_type,
                       const uint8_t *content, uintptr_t content_len,
                       uintptr_t padding_len,
                       uint8_t *record_out, uintptr_t record_cap,
                       uintptr_t *written);
int oxi_aes_tls13_open(OxiAesTls13Key *k,
                       const uint8_t *record, uintptr_t record_len,
                       uint8_t *content_out, uintptr_t content_cap,
                       uint8_t *content_type_out,
                       uintptr_t *written);

/* ── DRBG ─────────────────────────────────────────────────────────── */

/*
 * OxiDrbg holds any of the nine SP 800-90A DRBGs, built by one of nine
 * _new_rbg functions (oxi_hmac_drbg_sha{256,384,512}_new_rbg,
 * oxi_hash_drbg_sha{256,384,512}_new_rbg and
 * oxi_ctr_drbg_aes{128,192,256}_new_rbg). The module draws the entropy
 * input and nonce itself; no function takes them from the caller. A call
 * that finds the handle in use returns Busy = 32 and changes nothing.
 * The header also declares a typed handle per DRBG, each with _new,
 * _instantiate_from_module, _reseed_from_module and _free, and _generate
 * for the HMAC and Hash DRBGs or _generate_df for the CTR DRBGs. Of
 * these, the ECDSA, RSA and DH-3072 functions take
 * OxiHmacDrbgSha256 only.
 */
typedef struct OxiHmacDrbgSha256 OxiHmacDrbgSha256;

int  oxi_hmac_drbg_sha256_new_rbg(OxiDrbg **out);
int  oxi_drbg_instantiate(OxiDrbg *h, const uint8_t *perso, uintptr_t perso_len);
int  oxi_drbg_reseed(OxiDrbg *h, const uint8_t *additional, uintptr_t additional_len);
int  oxi_drbg_generate(OxiDrbg *h,
                       const uint8_t *additional,
                       uintptr_t additional_len,
                       uint8_t *out,
                       uintptr_t out_len);
int  oxi_drbg_strength_bits(const OxiDrbg *h, uint32_t *out);
void oxi_drbg_free(OxiDrbg *h);

/* ── RSA-2048 ─────────────────────────────────────────────────────── */

/*
 * The private key is generated inside the module from a DRBG, with its
 * pairwise consistency test; there is no import of private key
 * components. The header declares the same functions for 3072 and 4096,
 * and PSS signing and verification and OAEP encryption and decryption.
 */
typedef struct OxiRsaPrivateKey2048 OxiRsaPrivateKey2048;

int  oxi_rsa_2048_private_key_new_generate(OxiHmacDrbgSha256 *drbg,
                                           uint64_t e,
                                           OxiRsaPrivateKey2048 **out_key);
int  oxi_rsa_2048_sign_pkcs1_v15_sha256(const OxiRsaPrivateKey2048 *key,
                                        const uint8_t *msg_ptr,
                                        uintptr_t msg_len,
                                        uint8_t *sig_out);
int  oxi_rsa_2048_modulus(const OxiRsaPrivateKey2048 *key, uint8_t *modulus_out);
void oxi_rsa_2048_private_key_free(OxiRsaPrivateKey2048 *key);

/*
 * Returns Ok = 0 for a valid signature, TagMismatch = 22 for one that does
 * not verify, and InvalidInput = 5 for an argument the function does not
 * accept, an invalid modulus or exponent and a signature not below the
 * modulus included. An argument error, NotOperational = 1 or
 * AlgorithmRestricted = 6 comes before any answer about the signature, and
 * NotOperational = 1 replaces that answer if the module fails during the
 * call. The header declares the same function with SHA-384 and SHA-512, its
 * name ending in _sha384 or _sha512, for both schemes at each size.
 */
int  oxi_rsa_pkcs1_v15_verify_2048_sha256(const uint8_t *n_ptr,
                                          uint64_t e,
                                          const uint8_t *msg_ptr,
                                          uintptr_t msg_len,
                                          const uint8_t *sig_ptr);

/* ── ECDSA P-256 ──────────────────────────────────────────────────── */

/*
 * The header declares the same functions for P-384 with SHA-384. It also
 * declares four functions that are removed at ABI 5:
 * oxi_ecdsa_p256_sign_with_k and oxi_ecdsa_p384_sign_with_k, which took
 * the private scalar and the per-message secret k from the caller and
 * refuse every call, and oxi_ecdsa_p256_derive_public_key and
 * oxi_ecdsa_p384_derive_public_key, which take the private scalar.
 */
typedef struct OxiEcdsaP256PrivateKey OxiEcdsaP256PrivateKey;

int  oxi_ecdsa_p256_private_key_new_generate(OxiHmacDrbgSha256 *drbg,
                                             OxiEcdsaP256PrivateKey **out_key);
int  oxi_ecdsa_p256_private_key_sign_sha256(const OxiEcdsaP256PrivateKey *key,
                                            OxiHmacDrbgSha256 *drbg,
                                            const uint8_t *msg_ptr,
                                            uintptr_t msg_len,
                                            uint8_t *sig_out);
/* public_key_out takes the 65-byte uncompressed SEC1 public key. */
int  oxi_ecdsa_p256_private_key_public_key(const OxiEcdsaP256PrivateKey *key,
                                           uint8_t *public_key_out);
void oxi_ecdsa_p256_private_key_free(OxiEcdsaP256PrivateKey *key);

/*
 * Returns Ok = 0 for a valid signature, TagMismatch = 22 for one that does
 * not verify, InvalidInput = 5 for an invalid public key or an r or s out of
 * range, or an argument or module error code.
 */
int  oxi_ecdsa_p256_verify(const uint8_t *public_key_ptr,
                           const uint8_t *msg_ptr,
                           uintptr_t msg_len,
                           const uint8_t *sig_ptr);

/* ── Ed25519 ──────────────────────────────────────────────────────── */

/*
 * The private key is the caller's 32-byte seed; there is no Ed25519 key
 * handle. oxi_ed25519_keygen derives the public key from the seed and
 * draws nothing. It is deprecated, has no replacement in this ABI and is
 * removed at ABI 5.
 */
int oxi_ed25519_keygen(const uint8_t *seed_ptr, uint8_t *public_key_out);
int oxi_ed25519_sign(const uint8_t *seed_ptr,
                     const uint8_t *msg_ptr,
                     uintptr_t msg_len,
                     uint8_t *sig_out);
/*
 * Returns Ok = 0 for a valid signature, TagMismatch = 22 for any
 * verification failure (an invalid public key or a malformed signature
 * included), or an argument or module error code.
 */
int oxi_ed25519_verify(const uint8_t *public_key_ptr,
                       const uint8_t *msg_ptr,
                       uintptr_t msg_len,
                       const uint8_t *sig_ptr);

/* ── ECDH P-256 ───────────────────────────────────────────────────── */

/*
 * A key handle serves one key agreement, and no function returns or
 * accepts its private key. public_key_out takes the 65-byte uncompressed
 * SEC1 public key. The shared-secret call destroys the key whatever it
 * returns: once *key is found to be a P-256 ECDH key, the handle is
 * zeroized and freed and *key is NULL. That is why it takes the address of
 * the caller's pointer. The shared secret is the 32-byte x-coordinate
 * (SP 800-56Ar3 §5.7.1.2); pass it through a KDF before using it as keying
 * material. The free function is for a key that was not used.
 *
 * The header declares the same functions for P-384, and four that passed
 * private keys as bytes: oxi_ecdh_p256_generate_keypair,
 * oxi_ecdh_p256_compute_shared_secret and their P-384 forms. They refuse
 * every call and are removed at ABI 5.
 */
typedef struct OxiEcdhP256PrivateKey OxiEcdhP256PrivateKey;

int  oxi_ecdh_p256_private_key_new_generate_rbg(OxiDrbg *drbg,
                                                uint8_t *public_key_out,
                                                OxiEcdhP256PrivateKey **out);
int  oxi_ecdh_p256_private_key_shared_secret(OxiEcdhP256PrivateKey **key,
                                             const uint8_t *peer_public_key,
                                             uint8_t *shared_secret_out);
void oxi_ecdh_p256_private_key_free(OxiEcdhP256PrivateKey *key);

/* ── SLH-DSA ──────────────────────────────────────────────────────── */

/*
 * Each of the twelve FIPS 205 parameter sets, <set> one of sha2_128s,
 * sha2_128f, sha2_192s, sha2_192f, sha2_256s, sha2_256f and the six
 * shake_ sets of the same names, has the four functions shown here for
 * SHA2-128s.
 */

/*
 * Key generation (FIPS 205 §10.1 Algorithm 21). Draws SK.seed, SK.prf
 * and PK.seed from the caller's DRBG handle, n bytes each, builds the
 * pair and runs the pairwise consistency test before anything is
 * written. A DRBG below 8n bits of strength returns RbgTooWeak = 31
 * before any draw; a failed test returns ConditionalTestFailed = 3 and
 * puts the module in its error state. pk_out takes 2n bytes, sk_out 4n.
 */
int oxi_slh_dsa_sha2_128s_keygen_rbg(OxiDrbg *rbg, uint8_t *pk_out, uint8_t *sk_out);

/*
 * Deprecated. Key generation from a caller-supplied 3n-byte seed
 * SK.seed || SK.prf || PK.seed (FIPS 205 §9.1 Algorithm 18), with the
 * same pairwise consistency test. Not the approved key generation
 * service; removed at the next ABI number.
 */
int oxi_slh_dsa_sha2_128s_keygen(const uint8_t *xi_ptr, uint8_t *pk_out, uint8_t *sk_out);

/* Deterministic signing (FIPS 205 §10.2.1 Algorithm 22). */
int oxi_slh_dsa_sha2_128s_sign(const uint8_t *sk_ptr,
                               const uint8_t *msg_ptr, uintptr_t msg_len,
                               const uint8_t *ctx_ptr, uintptr_t ctx_len,
                               uint8_t *sig_out);

/* Verification (FIPS 205 §10.3 Algorithm 24). */
int oxi_slh_dsa_sha2_128s_verify(const uint8_t *pk_ptr,
                                 const uint8_t *msg_ptr, uintptr_t msg_len,
                                 const uint8_t *ctx_ptr, uintptr_t ctx_len,
                                 const uint8_t *sig_ptr);

/* ── Version ──────────────────────────────────────────────────────── */

/*
 * The ABI number of this C interface. It changes only
 * when the interface breaks compatibility, never when functions are
 * added. Callable before oxi_init and in any module state.
 */
int oxi_abi_version(void);

/*
 * The LAMA manifest describing this interface, as a null-terminated
 * string owned by the library; the caller must not free it.
 */
const char *lama_manifest(void);

#ifdef __cplusplus
}
#endif

#endif /* OXICRYPT_H */
```

## Naming conventions

| Pattern | Meaning |
|---------|---------|
| `oxi_` | All public symbols are prefixed to avoid collisions. |
| `_new`, `_new_rbg`, `_key_new`, `_private_key_new_generate`, `_private_key_new_generate_rbg` | Allocates a handle and returns it through a double pointer. |
| `_free` | Deallocates a handle. Safe to call with NULL. |
| Output-last | Output parameters come after the input parameters; a variable-length output is followed by its length or capacity. |
| `_verify` | Returns `Ok = 0` for a valid signature or MAC and `TagMismatch = 22` for one that does not verify. A malformed public key or signature returns 22 too, except from an ECDSA or RSA function, which returns `InvalidInput = 5` for an invalid key, an `r` or `s` out of range or an RSA signature not below the modulus; an HMAC or CMAC function returns the code of its refusal for a call it does not accept. `oxi_lms_verify_any` returns `InvalidInput = 5` for an input that names no parameter pair. |

## Memory model

- Handles are allocated by the library with Rust's global allocator and
  exposed as opaque pointers.
- Output buffers are always caller-allocated with known sizes.
- Handles must be freed with the corresponding `_free` function, once,
  and not while another thread uses them. The ECDH shared-secret call
  frees the key handle it takes and sets the caller's pointer to NULL, so
  only an unused ECDH key goes to `_free`.
- Passing NULL to `_free` is a no-op (safe).

## Thread safety

- Call `oxi_init` from one thread before starting others. Concurrent
  first calls are also safe: one runs the self-tests, and the others
  wait for it to finish and return `Ok = 0` if it succeeded or
  `NotOperational = 1` if it failed. In a child process forked while
  another thread ran the self-tests, a call returns `NotOperational = 1`
  at once, and the module in the child is in its error state.
- Any number of threads may use one AES key handle at once, unless it is a
  TLS record key, `OxiAesTls13Key` or `OxiAesTls12Key`.
- Calls on one `OxiHash`, `OxiHmac`, `OxiShake`, `OxiDrbg`,
  `OxiAesTls13Key` or `OxiAesTls12Key` handle from several threads are
  safe: a call that finds the handle in use returns `Busy = 32` and
  changes nothing.
- The typed DRBG handles, such as `OxiHmacDrbgSha256`, have no such
  check. Serialise every call on one of them, or use one handle per
  thread.
- An ECDH private-key handle has no busy flag. One thread uses it at a
  time.

## Implementation plan

1. ✅ **Complete** (PR #6) — `crates/oxicrypt-ffi/` builds as `cdylib` +
   `staticlib` (`rlib` deliberately omitted; the crate is FFI-only).
2. ✅ **Complete** (PR #7) — `extern "C"` functions implemented as thin
   wrappers over the Rust API: `oxi_init`, `oxi_active_profile`,
   `oxi_is_operational`, `oxi_sha256`, `oxi_sha512`, `oxi_hmac_sha256`,
   and AES-GCM over an opaque key handle (the header's `oxi_aes_gcm_*`
   functions). Streaming AES-GCM exposure deferred —
   the underlying `oxicrypt-aes` public API does not expose streaming
   GCM yet; exposing a caller-managed streaming surface ahead of the
   Rust API would invert the dependency direction.
3. ✅ **Complete** (PR #6) — `oxicrypt.h` is cbindgen-generated and
   committed under version control. Deterministic regeneration is
   verified by build (force-delete + rebuild yields empty diff).
4. ✅ **Complete** (PR #7) — C integration test harness lives at
   `crates/oxicrypt-ffi/tests/c-integration/`, with `make test-cdylib`
   and `make test-staticlib` independent targets. Tests cover the
   McGrew/Viega Case 15 vector (AES-256, no AAD), decrypt round-trip,
   tag tamper rejection (`OxiResult::TagMismatch=22`), and handle
   lifecycle (NULL-free safe no-op, NULL-arg rejection). The harness
   also has a `make test-unsigned` target, which checks that
   `oxi_init` refuses unsigned artifacts; every target signs its own
   copies of the release artifacts and runs on Linux only.
5. ✅ **Complete** (PR #6) — The FFI crate sits outside the FIPS
   boundary and translates for the in-boundary algorithm crates. Both
   the cdylib and staticlib outputs embed the integrity slot per F8.
   `oxicrypt-integrity-sign --sign --key …` signs the shared library; a
   consumer linking the static archive signs the binary they produce,
   since an archive is a build input with no loadable image to verify.

**Future work** (tracked separately):

- Streaming AES-GCM exposure once `oxicrypt-aes` adds streaming Rust API.
- KMAC C ABI exposure (adding `oxi_kmac*` symbols and handle types as
  needed).
- Language bindings (Python, Go, Java, Node, .NET) — separate
  adoption-accessories chunks, each consuming the C ABI.

## What this document is NOT

This is a design document, not a commitment to API stability. The
function signatures may change during implementation. The intent is
to signal the API shape so that potential users and binding authors
can plan against it.
