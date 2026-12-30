# Using oxicrypt

This guide walks through the oxicrypt API, from module initialization through
algorithm usage. All public APIs enforce the FIPS 140-3 module state machine:
you must initialize the module before calling any cryptographic operation.

## Module initialization

Every program using oxicrypt must initialize the module once at startup.
This runs all power-up known-answer tests and the software integrity check
before any cryptographic service becomes available.

```rust
use oxicrypt_module::{initialize_with_tests, require_operational, KatEntry};

fn main() -> Result<(), oxicrypt_module::Error> {
    // Collect KATs from every algorithm crate you use.
    // Each crate exposes a KATS constant with its test entries.
    let mut all_kats = Vec::new();
    all_kats.extend_from_slice(oxicrypt_sha::KATS);
    all_kats.extend_from_slice(oxicrypt_hmac::KATS);
    all_kats.extend_from_slice(oxicrypt_aes::KATS);
    all_kats.extend_from_slice(oxicrypt_drbg::KATS);

    // Initialize the module. The integrity group runs first and is a
    // separate, required argument, then every algorithm KAT runs in
    // order. If any test fails, the module enters an error state and
    // all subsequent require_operational() calls will fail.
    initialize_with_tests(oxicrypt_integrity::KATS, &all_kats)?;

    // From this point, all approved services are available.
    require_operational()?;
    Ok(())
}
```

The module has five states: `PowerOff`, `SelfTest`, `Operational`,
`Error` and `IntegrityUnverified`. `Error` and `IntegrityUnverified` are
terminal: the module cannot recover, and the process must be restarted.
Every approved service entry point, such as `Sha256::new` or `sha256`,
calls `require_operational()`, which refuses unless the module is
`Operational`. A method that releases output from an object built
earlier, such as `Sha256::finalize_into`, first runs the check of
`require_self_test_started()`, which admits `Operational`, and `SelfTest`
only on the thread running the power-up self-tests. `finalize_into` checks
again before it writes the output and then admits `Operational` only.
Either way you get a `NotOperational` error rather than silent misbehavior
if initialization fails.

## Hashing (SHA-2, SHA-3)

oxicrypt provides both one-shot functions and streaming hashers for the
SHA-2 and SHA-3 hash functions. SHA-1 is not offered as a digest: it serves
only inside HMAC and the key derivation over it.

### One-shot hashing

```rust
use oxicrypt_sha::{sha256, sha3_256};

let digest = sha256(b"hello world")?;    // [u8; 32]
let digest = sha3_256(b"hello world")?;  // [u8; 32]
```

### Streaming (multi-part) hashing

```rust
use oxicrypt_sha::Sha256;

let mut hasher = Sha256::new()?;
hasher.update(b"hello ");
hasher.update(b"world");
let mut digest = [0u8; 32];
hasher.finalize_into(&mut digest)?;
```

`finalize()` and the one-shot functions above return the digest by value and
are for public input. For a secret, use `finalize_into` or `sha256_into`,
with an output your code zeroizes.

A SHA-2 message has a length bound, 2^61 - 1 bytes for SHA-256 and
2^64 - 1 for SHA-512. An `update` past it, or one in a module that has
failed, zeroizes the hasher, and the finalize returns the error.

All SHA-2 and SHA-3 variants follow the same pattern: `Sha224`, `Sha256`,
`Sha384`, `Sha512`, and `Sha3_224`, `Sha3_256`, `Sha3_384` and `Sha3_512`
from `oxicrypt_sha::sha3`, which are built with `new_224` to `new_512`.
Truncated SHA-512 variants are available as `Sha512_224` and `Sha512_256`.

## HMAC

```rust
use oxicrypt_hmac::HmacSha256;

let mut mac = HmacSha256::new(b"a key of at least fourteen bytes")?;
mac.update(b"message to authenticate");
let mut tag = [0u8; 32];
mac.finalize_into(&mut tag)?;
```

The key is 14 to 65,536 bytes; `new` refuses any other length with
`Error::InvalidInput`. `finalize_into` consumes the object and writes the
whole MAC. A MAC that is itself a secret, such as one used as a key, goes in
storage your code zeroizes.

`verify` checks a MAC you received:

```rust
use oxicrypt_hmac::{HmacSha256, MacError};

fn check(message: &[u8], received: &[u8; 32]) -> Result<(), MacError> {
    let mut mac = HmacSha256::new(b"a key of at least fourteen bytes")?;
    mac.update(message);
    mac.verify(received)
}
```

`Ok(())` means that `received` is the MAC of the message under the key. On
`MacError::Mismatch`, discard the message. `MacError::Module` carries the
module's refusal and says nothing about the MAC.

`verify` consumes the object, computes the MAC, compares the two inside the module
and does not return the computed MAC. It takes the whole MAC only: an array of
another length does not compile. The module counts no failed verifications.

All eleven HMAC instantiations are available: `HmacSha1`, `HmacSha224`,
`HmacSha256`, `HmacSha384`, `HmacSha512`, `HmacSha512_224`,
`HmacSha512_256`, `HmacSha3_224`, `HmacSha3_256`, `HmacSha3_384`,
`HmacSha3_512`.

## XOF and SP 800-185 functions

### SHAKE (extendable output)

```rust
use oxicrypt_xof::{shake256, Shake256};

// One-shot: ask for a fixed number of output bytes via the const generic.
let digest: [u8; 64] = shake256(b"hello world")?;

// Streaming: absorb, finalize, then squeeze as much as you need.
let mut xof = Shake256::new()?;
xof.update(b"hello ");
xof.update(b"world");
xof.finalize();
let mut out = [0u8; 100];
xof.squeeze(&mut out)?;         // squeeze may be called repeatedly
```

`shake128` and `shake256` return the output by value and are for public
input. For a secret, use `shake128_into` or `shake256_into`, or the reader
that `into_reader` returns, with an output your code zeroizes:

```rust
use oxicrypt_xof::Shake256;

let mut xof = Shake256::new()?;
xof.update(b"secret seed");
let mut reader = xof.into_reader()?;   // consumes the absorbing object
let mut first = [0u8; 32];
let mut second = [0u8; 32];
reader.squeeze(&mut first)?;
reader.squeeze(&mut second)?;          // the next 32 bytes
```

### Hash, HMAC and SHAKE from C

`oxi_sha256`, `oxi_hmac_sha256`, `oxi_shake128` and their like take the whole
message in one call; one SHAKE call writes at most 65,536 bytes. A message
that arrives in parts goes through an `OxiHash`, `OxiHmac` or `OxiShake`
handle, made by the constructor of its algorithm:

```c
OxiHash *h = NULL;
uint8_t digest[32];
int rc = oxi_sha256_new(&h);
if (rc == OXI_RESULT_OK) rc = oxi_hash_update(h, part1, part1_len);
if (rc == OXI_RESULT_OK) rc = oxi_hash_update(h, part2, part2_len);
if (rc == OXI_RESULT_OK) rc = oxi_hash_finalize(h, digest, sizeof digest);
oxi_hash_free(h);                      /* NULL is a no-op */
if (rc != OXI_RESULT_OK) return rc;    /* digest is unwritten */
```

An `OxiHmac` handle is used the same way, from `oxi_hmac_sha256_new(key,
key_len, &h)` to `oxi_hmac_finalize`. An `OxiShake` handle has no finalize:
the first `oxi_shake_squeeze` ends the message, and each call writes the next
bytes of the output, at most 65,536 at a time.

```c
OxiShake *s = NULL;
uint8_t first[32], second[32];
int rc = oxi_shake256_new(&s);
if (rc == OXI_RESULT_OK) rc = oxi_shake_update(s, seed, seed_len);
if (rc == OXI_RESULT_OK) rc = oxi_shake_squeeze(s, first, sizeof first);
if (rc == OXI_RESULT_OK) rc = oxi_shake_squeeze(s, second, sizeof second);
oxi_shake_free(s);
if (rc != OXI_RESULT_OK) return rc;
```

To check a received HMAC, pass it to the `_verify` function. It compares the
whole MAC without an exit at the first difference and does not return the one
it computed:

```c
int rc = oxi_hmac_sha256_verify(key, key_len, message, message_len, mac);
if (rc == OXI_RESULT_TAG_MISMATCH) return reject(message);  /* not its MAC */
if (rc != OXI_RESULT_OK) return rc;                         /* no answer */
```

`oxi_hmac_verify(h, mac, mac_len)` does the same for the message of an
`OxiHmac` handle, in place of `oxi_hmac_finalize`, and ends the handle. A
`mac_len` that is not the MAC length returns `OXI_RESULT_INVALID_INPUT` and
leaves the handle as it was. For a truncated MAC, compute the MAC, truncate it
and compare with `oxi_secret_eq`.

A handle computes one digest, one MAC or one output, and has no reset. A
Rust program that uses the signed library has the same three as
`Module::hash`, `Module::hmac` and `Module::shake` in the `oxicrypt` crate.
It checks a received HMAC with `Module::hmac_sha256_verify`, or the method of
another hash, and with `Hmac::verify` on a handle. Both return
`Error::TagMismatch` for a wrong MAC, and `Hmac::verify` consumes the handle.

### KMAC (keyed MAC)

```rust
use oxicrypt_xof::kmac256;

// key, message, customization string S (b"" if unused).
let tag: [u8; 32] = kmac256(b"my-secret-key", b"message", b"")?;
```

### TupleHash (unambiguous tuple hashing)

```rust
use oxicrypt_xof::TupleHash128;

let mut th = TupleHash128::new(b"")?;   // S = customization string
th.update(b"first");                    // each update is one tuple element
th.update(b"second");
let mut out = [0u8; 32];
th.finalize_into(&mut out);
```

## AES

### AES-GCM (authenticated encryption)

```rust
use oxicrypt_aes::{GcmKey, gcm_encrypt, gcm_decrypt};
use oxicrypt_drbg::HmacDrbgSha256;

let mut key = GcmKey::new();  // an empty key, refused until it is set
key.set_key(&key_bytes)?;     // 16, 24 or 32 bytes
let mut drbg = HmacDrbgSha256::new();
drbg.instantiate_from_module(b"")?;
let aad = b"additional authenticated data";
let plaintext = b"secret message";

// Encrypt: the module draws the 96-bit IV from `drbg` and returns it
// with the 128-bit tag.
let mut ciphertext = vec![0u8; plaintext.len()];
let sealed = gcm_encrypt(&key, &mut drbg, aad, plaintext, &mut ciphertext)?;

// Decrypt with the IV and tag the encryption returned.
let mut recovered = vec![0u8; ciphertext.len()];
gcm_decrypt(&key, &sealed.iv, aad, &ciphertext, &sealed.tag, &mut recovered)?;
```

Any of the module's DRBG types can be passed as `drbg`. Plaintext is
limited to 2^36 − 32 bytes and AAD to 2^61 − 1 bytes.

Set a key where it will stay. Moving a key after it is set may leave a copy
at the old address that nothing zeroizes.

### AES-CTR (streaming cipher)

```rust
use oxicrypt_aes::{CtrKey, ctr};

let mut key = CtrKey::new();
key.set_key(&key_bytes)?;
let counter = [0u8; 16];  // Initial counter block
let mut output = vec![0u8; plaintext.len()];
ctr(&key, &counter, &plaintext, &mut output)?;
// Decrypt is the same operation (XOR is its own inverse)
```

### AES-CBC

```rust
use oxicrypt_aes::{CbcKey, cbc_encrypt, cbc_decrypt};

let mut key = CbcKey::new();
key.set_key(&key_bytes)?;
let iv = [0u8; 16];
let mut ct = vec![0u8; plaintext.len()];  // Must be block-aligned
cbc_encrypt(&key, &iv, &plaintext, &mut ct)?;
```

### AES-XTS (storage encryption)

```rust
use oxicrypt_aes::{XtsKey, xts_decrypt, xts_encrypt};

// 64 bytes are two independent AES-256 keys, Key_1 then Key_2. Every data
// unit under this key is one 512-byte sector.
let mut key = XtsKey::new();
key.set_key(&two_keys, 512)?;
let mut ct = vec![0u8; sector.len()];
xts_encrypt(&key, sector_number, &sector, &mut ct)?;
let mut pt = vec![0u8; ct.len()];
xts_decrypt(&key, sector_number, &ct, &mut pt)?;
```

The data unit number is a `u128`. XTS gives confidentiality for storage and
authenticates nothing: a changed ciphertext decrypts to other plaintext and no
error.

### TLS 1.3 records

```rust
use oxicrypt_aes::Tls13RecordKey;

// The traffic key (16 or 32 bytes) and IV of one direction, from the key
// schedule of the handshake. Never set the same key bytes to seal twice.
let mut sealing = Tls13RecordKey::new();
sealing.set_seal_key(&write_key, &write_iv)?;

// Content type 23 is application data, and no padding is added.
let mut record = vec![0u8; 5 + content.len() + 1 + 16];
let len = sealing.seal(23, content, 0, &mut record)?;

let mut opening = Tls13RecordKey::new();
opening.set_open_key(&read_key, &read_iv)?;
// A record shorter than 22 bytes is refused, whatever the buffer.
let mut out = vec![0u8; received.len().saturating_sub(21)];
let (content_type, content_len) = opening.open(received, &mut out)?;
let content = &out[..content_len];
```

The key builds each IV from its own sequence number. When an open fails, send
the alert and end the connection. A tag that does not verify closes the key,
and so does a record that verifies and holds no content type. The one exception
is a key set with `set_open_key_skipping`, for a server that rejects early data:
when an open returns `TagMismatch` and `records_left()` is still above 0, drop
the record and continue.
`records_left()` tells when a sealing key needs a key update.

### TLS 1.2 records

```rust
use oxicrypt_aes::Tls12RecordKey;

// The write key (16 or 32 bytes) and 4-byte salt of one direction, from the
// key block of the handshake. Never set the same key bytes to seal twice.
let mut sealing = Tls12RecordKey::new();
sealing.set_seal_key(&write_key, &write_salt)?;

// Content type 23 is application data.
let mut record = vec![0u8; 5 + 8 + content.len() + 16];
let len = sealing.seal(23, content, &mut record)?;

let mut opening = Tls12RecordKey::new();
opening.set_open_key(&read_key, &read_salt)?;
// A record shorter than 29 bytes is refused, whatever the buffer.
let mut out = vec![0u8; received.len().saturating_sub(29)];
let (content_type, content_len) = opening.open(received, &mut out)?;
let content = &out[..content_len];
```

The key writes its sequence number into each record as the explicit nonce. When
an open fails, send the alert and end the connection: a tag that does not verify
closes the key, and no TLS 1.2 key tolerates one. TLS 1.2 has no key update, so
when `records_left()` of a sealing key nears 0, run a new handshake.

### TLS records from C

```c
#include "oxicrypt.h"

/* The traffic key (16 or 32 bytes) and 12-byte IV value of one direction.
 * Never build a second seal key from the same key bytes. */
OxiAesTls13Key *sealing = NULL;
int rc = oxi_aes_tls13_seal_key_new(write_key, write_key_len, write_iv, &sealing);
if (rc != 0) return rc;

/* Content type 23 is application data, and no padding is added. */
uint8_t record[5 + 16384 + 1 + 16];
uintptr_t record_len = 0;
rc = oxi_aes_tls13_seal(sealing, 23, content, content_len, 0, record, sizeof record, &record_len);
if (rc != 0) goto end_connection;

/* 0 is for every key but that of a server that skips rejected early data. */
OxiAesTls13Key *opening = NULL;
rc = oxi_aes_tls13_open_key_new(read_key, read_key_len, read_iv, 0, &opening);
if (rc != 0) goto end_connection;

/* Room for the decrypted body: the content, its type and the padding. */
uint8_t plain[16384 + 1];
uint8_t type = 0;
uintptr_t plain_len = 0;
rc = oxi_aes_tls13_open(opening, received, received_len, plain, sizeof plain, &type, &plain_len);
if (rc != 0) goto end_connection;   /* 22: send bad_record_mac first */
```

`oxi_aes_tls13_key_records_left` tells when a sealing key needs a key update, and
`oxi_aes_tls13_key_free` zeroizes and releases a handle. The `oxi_aes_tls12_*`
functions do the same for TLS 1.2, with a 4-byte salt and without the padding and
the early data. Use a handle from one thread at a time, or retry on `Busy = 32`,
and never in a child of the process that built it. The header lists, at each of
the two types, what the TLS implementation that calls them has to do.

### TLS records with the `oxicrypt` crate

```rust
// `module` is what `Module::init` returned.
let mut sealing = module.aes_tls13_seal_key(&write_key, &write_iv)?;
let mut record = vec![0u8; content.len() + 22];
let record_len = module.aes_tls13_seal(&mut sealing, 23, &content, 0, &mut record)?;

let mut opening = module.aes_tls13_open_key(&read_key, &read_iv, 0)?;
let mut plain = vec![0u8; 16384 + 1];
let (content_type, len) = module.aes_tls13_open(&mut opening, &received, &mut plain)?;
let content = &plain[..len];
```

The last argument of `aes_tls13_open_key` is 0 for every key but that of a server
that skips rejected early data, which derives it from its `max_early_data_size`.
`module.aes_tls13_records_left(&sealing)?` tells when a key update is due. The five
`aes_tls12_*` methods do the same for TLS 1.2, with a 4-byte salt and without the
padding and the early data. On an error the output is zeroized, and the
documentation of each method says whether the key can still be used. A key is
zeroized and released when it is dropped. What the TLS implementation has to do is
the same as in C, and the header is the place that lists it.

### Key wrapping (SP 800-38F)

```rust
use oxicrypt_aes::{KwKey, kw_wrap, kw_unwrap};

let mut kek = KwKey::new();
kek.set_key(&kek_bytes)?;
let mut wrapped = vec![0u8; key_to_wrap.len() + 8];  // +8 for integrity check value
kw_wrap(&kek, &key_to_wrap, &mut wrapped)?;
```

## DRBG (random number generation)

```rust
use oxicrypt_drbg::CtrDrbgAes256;

// The module seeds the instance from its own entropy source; the
// argument is an optional personalization string.
let mut drbg = CtrDrbgAes256::new();
drbg.instantiate_from_module(b"my-application")?;

// Generate random bytes (optional additional input, then the output).
let mut random_bytes = [0u8; 32];
drbg.generate_df(None, &mut random_bytes)?;

// Reseed from the module on demand; the instance also reseeds itself after
// 2^17 bits of output and when its reseed counter reaches the SP 800-90A
// interval.
drbg.reseed_from_module(&[])?;
```

Three DRBG families are available: `CtrDrbgAes128` / `CtrDrbgAes192` /
`CtrDrbgAes256`, `HashDrbgSha256` / `HashDrbgSha384` / `HashDrbgSha512`,
and `HmacDrbgSha256` / `HmacDrbgSha384` / `HmacDrbgSha512`.

## RSA

### Sign and verify

```rust
use oxicrypt_rsa::{RsaHash, RsaPrivateKey2048, SignatureError, pkcs1_v15_verify_2048};

// Import a key (runs pairwise consistency test on construction)
let key = RsaPrivateKey2048::from_components(&n_bytes, 65537, &d_bytes)?;

// Sign with PKCS#1 v1.5
let signature = key.sign_pkcs1_v15_sha256(b"message to sign")?;  // [u8; 256]

// Verify (standalone function, only needs public key)
let (n, e) = (key.modulus_bytes()?, key.public_exponent()?);
match pkcs1_v15_verify_2048(RsaHash::Sha256, n, e, b"message to sign", &signature) {
    Ok(()) => { /* the signature is valid */ }
    Err(SignatureError::Mismatch) => { /* reject the message */ }
    // The module refused the call: InvalidInput for an invalid modulus or
    // exponent or a signature not below the modulus, NotOperational after a
    // failure. Reject the message here too.
    Err(e) => { /* reject the message and report e */ }
}
```

### Verification with the `oxicrypt` crate

A program that uses the signed library verifies through the `oxicrypt` crate:

```rust
use oxicrypt::{Error, RsaHash};

// `module` is what `Module::init` returned, `n` the modulus as 384 big-endian
// bytes and `signature` its 384 bytes.
match module.rsa_pss_verify_3072(RsaHash::Sha384, &n, 65537, message, &signature) {
    Ok(()) => { /* the signature is valid */ }
    Err(Error::SignatureInvalid) => { /* reject the message */ }
    // The library refused the call: InvalidInput for an invalid modulus or
    // exponent or a signature not below the modulus. Reject the message here too.
    Err(e) => { /* reject the message and report e */ }
}
```

### PSS signatures

```rust
use oxicrypt_rsa::RsaPrivateKey2048;

// Sign with PSS and DRBG-sampled salt
let signature = key.sign_pss_sha256(&mut drbg, b"message")?;
```

### Key generation

```rust
use oxicrypt_rsa::RsaPrivateKey2048;
use oxicrypt_drbg::HmacDrbgSha256;

let mut drbg = HmacDrbgSha256::new();
drbg.instantiate_from_module(b"")?;
let key = RsaPrivateKey2048::generate(&mut drbg, 65537)?;
```

## ECDSA P-256

### Key generation and signing

```rust
use oxicrypt_ecdsa::EcdsaP256PrivateKey;
use oxicrypt_drbg::HmacDrbgSha256;

let mut drbg = HmacDrbgSha256::new();
drbg.instantiate_from_module(b"")?;

// Generate a key (includes pairwise consistency test)
let key = EcdsaP256PrivateKey::generate(&mut drbg)?;

// Sign (DRBG-sampled k, rejection-sampled per FIPS 186-5 Section A.3.2)
let sig = key.sign_sha256(&mut drbg, b"message")?;  // [u8; 64] = r || s

// Get the public key for verification
let pk = key.public_key()?;  // [u8; 65] = 0x04 || X || Y
```

### Verification

```rust
use oxicrypt_ecdsa::{SignatureError, verify};

match verify(&public_key, b"message", &signature) {
    Ok(()) => { /* the signature is valid */ }
    Err(SignatureError::Mismatch) => { /* reject the message */ }
    // The module refused the call: InvalidInput for a public key that fails
    // validation or an r or s out of range, NotOperational after a failure.
    // Reject the message here too.
    Err(e) => { /* reject the message and report e */ }
}
```

### Verification with the `oxicrypt` crate

```rust
use oxicrypt::{Error, ecdsa_p256_signature_from_der};

// `module` is what `Module::init` returned, and `der` the signature as a TLS
// message or a certificate carries it. Any but the shortest DER encoding is
// refused with InvalidInput.
let signature = ecdsa_p256_signature_from_der(&der)?;  // [u8; 64] = r || s
match module.ecdsa_p256_verify(&public_key, &message, &signature) {
    Ok(()) => { /* the signature is valid */ }
    Err(Error::SignatureInvalid) => { /* reject the message */ }
    // As above: reject the message here too.
    Err(e) => { /* reject the message and report e */ }
}
```

The P-384 functions have the same form, with SHA-384, a 97-byte public key and
a 96-byte signature.

## Ed25519

```rust
use oxicrypt_eddsa::Ed25519PrivateKey;
use oxicrypt_drbg::HmacDrbgSha256;

let mut drbg = HmacDrbgSha256::new();
drbg.instantiate_from_module(b"")?;

// Generate a key (includes pairwise consistency test)
let key = Ed25519PrivateKey::generate(&mut drbg)?;

// Sign (deterministic per RFC 8032 — no per-signature DRBG draw)
let sig = key.sign(b"message")?;  // [u8; 64]

// Verify
let pk = key.public_key()?;
let valid = oxicrypt_eddsa::verify(&pk, b"message", &sig)?;
```

## ECDH P-256

```rust
use oxicrypt_ecdh::{compute_shared_secret_p256, generate_keypair_p256};

// `drbg` is an instantiated DRBG. Send `public_key` to the peer.
let (key, public_key) = generate_keypair_p256(&mut drbg)?;  // [u8; 65], SEC1 uncompressed

// The call takes the key, which serves this one agreement.
let shared_secret = compute_shared_secret_p256(key, &peer_public_key)?;
let z = shared_secret.as_bytes();  // &[u8; 32]
```

The shared secret is the x-coordinate of the resulting point. Before any
other use, derive keys from it with a method SP 800-56C Rev. 2 approves,
such as the one-call HKDF, `HkdfSha256::derive` (§5.1). It is zeroized when
`shared_secret` is dropped, so drop it once the keys are derived. The P-384
functions have the same form.

### ECDH with the `oxicrypt` crate

```rust
// `module` is what `Module::init` returned, and `drbg` an instantiated `Drbg`.
let (key, public_key) = module.ecdh_p256_generate(&mut drbg)?;  // [u8; 65]
let shared_secret = key.ecdh_shared_secret(&peer_public_key)?;  // consumes the key
let z = shared_secret.as_bytes();  // &[u8; 32]
```

The library holds the private key and destroys it in the second call, whatever
that returns, or when a key that was not used is dropped. After `fork` the child
has its own copy of a key that was not used, and the library does not detect it.
Use the key in one process only, and drop the copy in the other.

Before any other use of the shared secret, derive keys from it with a method
SP 800-56C Rev. 2 approves, such as the one-call HKDF, `Module::hkdf_sha256`
(§5). It is zeroized when `shared_secret` is dropped, so drop it once the keys
are derived. The P-384 functions have the same form.

## DH-3072 (finite-field key agreement)

```rust
use oxicrypt_dh::{generate_keypair_3072, compute_shared_secret_3072};
use oxicrypt_drbg::hmac::HmacDrbgSha256;

let mut drbg = HmacDrbgSha256::new();
drbg.instantiate_from_module(b"dh-keygen")?;

// Each party generates a key pair: (private x, public y), 384 bytes each.
let (alice_x, alice_y) = generate_keypair_3072(&mut drbg)?;
let (bob_x, bob_y) = generate_keypair_3072(&mut drbg)?;

// Exchange public keys, then each derives the same shared secret Z.
let z_alice = compute_shared_secret_3072(&alice_x, &bob_y)?;  // [u8; 384]
let z_bob = compute_shared_secret_3072(&bob_x, &alice_y)?;
assert_eq!(z_alice, z_bob);
```

The module checks that a peer's public key lies in [2, p − 2], the partial
validation of SP 800-56A Rev. 3 §5.6.2.3.2, which is enough for an ephemeral
key alone. Validate a static peer key in full (§5.6.2.3.1) before you pass
it: the module does not.

`Z` is the raw shared secret — feed it into a KDF such as the one-call
HKDF, `HkdfSha384::derive` (SP 800-56C Rev. 2 §5.1), before using it as
keying material. HKDF takes all 384 bytes. TLS 1.2 takes, as its
pre-master secret, `Z` without its leading zero bytes: strip them before
you pass it to `tls12_extended_master_secret` (RFC 5246 §8.1.2).

## ML-KEM (post-quantum key encapsulation, FIPS 203)

```rust
use oxicrypt_drbg::HmacDrbgSha256;
use oxicrypt_ml_kem::ml_kem_1024::{decapsulate, encapsulate, expand_key, keygen, keygen_with_seed};

// The module draws the 32-byte seeds d and z from a DRBG of at least
// 256-bit strength and runs the pairwise consistency test; returns
// (encapsulation key, decapsulation key).
let mut drbg = HmacDrbgSha256::new();
drbg.instantiate_from_module(b"")?;
let (ek, dk) = keygen(&mut drbg)?;

// To store the key as its seed, take d ‖ z too (it needs the same
// protection as the decapsulation key), and expand it again later.
let (seed, ek2, dk2) = keygen_with_seed(&mut drbg)?;
let (d, z) = seed.split_at(32);
assert_eq!(expand_key(d.try_into()?, z.try_into()?)?, (ek2, dk2));

// Sender encapsulates against the public ek; the module draws m from the DRBG.
let (ss_sender, ct) = encapsulate(&ek, &mut drbg)?;  // (shared secret, ciphertext)

// Recipient decapsulates the ciphertext to recover the same shared secret.
let ss_recipient = decapsulate(&dk, &ct)?;
assert_eq!(ss_sender, ss_recipient);   // both are [u8; 32]
```

`keygen`, `keygen_with_seed` and `encapsulate` return `RbgTooWeak`, before
any draw, for a DRBG below the parameter set's strength: 128 bits for
ML-KEM-512, 192 for ML-KEM-768, 256 for ML-KEM-1024. A failed pairwise
consistency test returns `ConditionalTestFailed` and puts the module in its
error state. A seed passed to `expand_key` is the caller's to zeroize.
ML-KEM-512 and ML-KEM-768 are available via the `ml_kem_512` /
`ml_kem_768` modules with the same API.

## ML-DSA (post-quantum signatures, FIPS 204)

```rust
use oxicrypt_drbg::HmacDrbgSha256;
use oxicrypt_ml_dsa::ml_dsa_87::{expand_key, keygen, keygen_with_seed, sign, verify};

// The module draws the 32-byte seed ξ from a DRBG of at least 256-bit
// strength and runs the pairwise consistency test; returns
// (public key, secret key).
let mut drbg = HmacDrbgSha256::new();
drbg.instantiate_from_module(b"")?;
let (pk, sk) = keygen(&mut drbg)?;

// To store the key as its seed, take ξ too (it needs the same protection
// as the secret key), and expand it again later.
let (xi, pk, sk) = keygen_with_seed(&mut drbg)?;
let (pk, sk) = expand_key(&xi)?;

// Sign with an empty context (the X.509 / CMS / OpenSSL 3.5 default).
let sig = sign(&sk, b"message to sign", b"")?;

// Verify returns Ok(()) on success, Err(..) on a bad signature.
verify(&pk, b"message to sign", b"", &sig)?;
```

ML-DSA-44 and ML-DSA-65 are available via the `ml_dsa_44` / `ml_dsa_65`
modules with the same API; their key generation requires a DRBG of at
least 192-bit strength.

## SLH-DSA (post-quantum stateless hash-based signatures, FIPS 205)

```rust
use oxicrypt_drbg::HmacDrbgSha256;
use oxicrypt_slh_dsa::slh_dsa_sha2_256s::{keygen, sign, verify};

// The module draws SK.seed, SK.prf and PK.seed from a DRBG of at least
// 256-bit strength and runs the pairwise consistency test; returns
// (public key, secret key). The secret key holds all three seeds.
let mut drbg = HmacDrbgSha256::new();
drbg.instantiate_from_module(b"")?;
let (pk, sk) = keygen(&mut drbg)?;

// Deterministic signing with an empty context.
let sig = sign(&sk, b"firmware image", b"")?;
verify(&pk, b"firmware image", b"", &sig)?;
```

`keygen` returns `RbgTooWeak`, before any draw, for a DRBG below `8 * N`
bits of strength: 128 bits for the 128-bit sets, 192 for the 192-bit sets,
256 for the 256-bit sets. A failed pairwise consistency test returns
`ConditionalTestFailed` and puts the module in its error state. The
deprecated `keygen_from_seed` takes the three seeds from the caller and is
not the approved key generation service. The other 11 parameter sets live
in their own `slh_dsa_{sha2,shake}_{128,192,256}{s,f}` modules with the
same API.

## LMS (signature verification, SP 800-208 §8.2)

LMS is verification-only here, across all 80 SP 800-208 parameter pairs.
SP 800-208 §8.1 confines key generation and signing to hardware modules,
so this crate holds no key material and offers neither service;
signatures come from elsewhere, in practice from a hardware module that
owns the tree state.

```rust
use oxicrypt_lms::lms_sha256_m24_h10_w4::verify;

// Pick the module matching the signer's (LMS, LM-OTS) parameter pair.
// `public_key` is `PUBLIC_KEY_LEN` bytes and `signature` `SIGNATURE_LEN`,
// both produced by the signer. Their typecodes name the pair, and
// `verify` rejects a key or signature from any other pair.
verify(&public_key, b"message", &signature)?;
```

When the pair is not known in advance, `verify_any` reads it from the
public key's typecodes and routes to that pair's `verify`:

```rust
use oxicrypt_lms::{verify_any, VerifyAnyError};

match verify_any(&public_key, b"message", &signature) {
    Ok(()) => { /* valid */ }
    // The key names none of the 80 pairs, or a length is not the pair's.
    Err(VerifyAnyError::Unroutable) => { /* not an SP 800-208 LMS key */ }
    Err(VerifyAnyError::VerificationFailed) => { /* invalid signature */ }
    Err(VerifyAnyError::Module(e)) => { /* module not operational, or profile blocks the pair */ }
}
```

## XMSS (signature verification, SP 800-208 §8.2)

XMSS is verification-only here. SP 800-208 §8.1 confines key generation
and signing to hardware modules, so this crate holds no key material and
offers neither service; signatures come from elsewhere, in practice from a
hardware module that owns the tree state.

```rust
use oxicrypt_xmss::verify;

// `public_key` is 68 bytes (OID ‖ root ‖ PUB_SEED) and `signature` 2500,
// both produced by the signer that owns the tree.
verify(&public_key, b"message", &signature)?;
```

`verify` returns `Ok(())` for a valid signature and
`Err(Error::InvalidInput)` for an invalid one. XMSS-SHA2_10_256 carries a
tree of height 10, so a signer's 1024 signatures all verify against the
one public key.

## Error handling

All approved-service functions return `Result<T, oxicrypt_module::Error>`.
The error type covers module-state violations, self-test failures, and
algorithm-specific invalid inputs:

```rust
match oxicrypt_sha::sha256(data) {
    Ok(digest) => { /* use digest */ }
    Err(oxicrypt_module::Error::NotOperational { current }) => {
        // Module not initialized or in error state
    }
    Err(e) => { /* other error */ }
}
```

Algorithm-specific crates may also return their own error types (e.g.,
`oxicrypt_aes::ModeError` for invalid IV lengths or tag mismatches,
`oxicrypt_drbg::DrbgError` for uninstantiated generators).

## FIPS mode gating

Every call that starts a service, such as a constructor, a key setter or a
one-call function, calls `oxicrypt_module::require_operational()` before any
cryptographic operation. A call that takes the result from an object built
earlier, such as `finalize_into`, `squeeze` or the `verify` of an HMAC, opens
with `require_self_test_started()`, which refuses a module that has not started
or has failed and also admits the thread running the power-up self-tests. Some
calls, among them the `finalize_into` of the hash and HMAC types, the HMAC
`verify`, the `squeeze` of `Shake128Reader` and `Shake256Reader`, and the
one-call SHAKE functions, also require the operational state again before they
release a result. This means:

1. If you forget to initialize, you get a clear error on the first call.
2. If a power-up KAT fails, the module locks out all services.
3. There is no "non-FIPS" mode — the module is either operational or not.

Internal `*_internal()` variants exist for use during self-tests (where the
module is in `SelfTest` state and `require_operational()` would fail). These
are marked `#[doc(hidden)]` and are not part of the public API.
