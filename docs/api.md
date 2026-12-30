# oxicrypt API reference

This document provides a quick-reference overview of the public API across
all oxicrypt crates. For detailed function signatures and type definitions,
build the rustdoc with `cargo doc --workspace --no-deps`.

## Crate map

| Crate | Purpose | `no_std` |
|-------|---------|----------|
| `oxicrypt-module` | Module state machine, self-test runner, comparison of secret values | Yes |
| `oxicrypt-integrity` | Pre-operational software integrity check (§7.10.2.2) | No (`std`) |
| `oxicrypt-sha` | SHA-2 and SHA-3 hash families, and SHA-1 for HMAC | Yes |
| `oxicrypt-xof` | SHAKE, cSHAKE, KMAC, TupleHash, ParallelHash | Yes |
| `oxicrypt-hmac` | HMAC over all 11 approved hashes | Yes |
| `oxicrypt-cmac` | AES-CMAC (SP 800-38B) | Yes |
| `oxicrypt-aes` | AES block cipher and modes, AES-GCM protection of TLS 1.2 and TLS 1.3 records | Yes |
| `oxicrypt-drbg` | CTR_DRBG, Hash_DRBG, HMAC_DRBG | Yes |
| `oxicrypt-kdf` | SP 800-108 KBKDF, HKDF, PBKDF2 | Yes |
| `oxicrypt-tls-kdf` | TLS 1.2 KDF with the extended master secret (RFC 7627), TLS 1.3 KDF (RFC 8446 §7.1) | Yes |
| `oxicrypt-rsa` | RSA-2048/3072/4096 sign/verify/encrypt/decrypt/keygen | Yes |
| `oxicrypt-ecdsa` | ECDSA P-256 and P-384 sign/verify/keygen | Yes |
| `oxicrypt-ecdh` | ECDH P-256 and P-384 key generation and shared secret | Yes |
| `oxicrypt-eddsa` | Ed25519 sign/verify/keygen | Yes |
| `oxicrypt-dh` | Finite-field DH-3072 (RFC 3526 Group 15) | Yes |
| `oxicrypt-ml-kem` | ML-KEM-512/768/1024 (FIPS 203) | Yes |
| `oxicrypt-ml-dsa` | ML-DSA-44/65/87 (FIPS 204) | Yes |
| `oxicrypt-slh-dsa` | SLH-DSA 12 param sets (FIPS 205) | Yes¹ |
| `oxicrypt-lms` | LMS / LM-OTS signature verification, 80 parameter pairs (SP 800-208) | Yes |
| `oxicrypt-xmss` | XMSS-SHA2_10_256 stateful HBS (SP 800-208) | Yes |
| `oxicrypt-test-vectors` | Generated KAT constants | Yes |

¹ `oxicrypt-slh-dsa` is `no_std` by default; the optional `parallel`
feature pulls in `rayon` (hence `std`).

`no_std` means the crate compiles without `std`, for any target with 64-bit
atomics. A module becomes operational on Linux, Android, macOS and Windows,
where it can record the initialising thread's id. The iOS code paths are
neither built nor tested, and iOS is not supported. On any other target
initialisation fails with `SelfTestFailed` naming `oxicrypt_module::THREAD_ID_CHECK`.

### Internal and out-of-boundary crates

These crates are not part of the module's public cryptographic
API. They are in-boundary internal infrastructure, or out-of-boundary
tooling, and are documented here only for completeness:

| Crate | Purpose |
|-------|---------|
| `oxicrypt-zeroize` | In-boundary / internal — volatile memory zeroization primitive |
| `oxicrypt-sha-accel` | In-boundary / internal — SHA-256 compression on SHA-NI, selected by the acceleration setting |
| `oxicrypt-aes-accel` | In-boundary / internal — AES block function on AES-NI and GHASH multiplication on PCLMULQDQ, selected by the acceleration setting |
| `oxicrypt-keccak-accel` | In-boundary / internal — four-way Keccak-f[1600] on AVX2, selected by the acceleration setting |
| `oxicrypt-timer` | In-boundary / internal — jitter-source timing primitive |
| `oxicrypt-entropy` | In-boundary / internal — entropy-source assessment support |
| `oxicrypt-imageread` | In-boundary / internal — reads of the module's own loaded image for the integrity test |
| `oxicrypt-platform` | In-boundary / internal — the module's own platform calls: operating-system random generator, process id, and the process-aware spin cell behind the DRBG seed path |
| `oxicrypt-maxwell` | Out-of-boundary tooling / internal — SP 800-90B entropy-estimation tooling |
| `oxicrypt-ffi` | Out-of-boundary tooling / internal — C ABI foreign-function interface |

## Module lifecycle

```
PowerOff ──initialize_with_tests()──> SelfTest ──(all KATs pass)──> Operational
                                         │
                                    (any KAT fails)
                                         │
                                         v
                                       Error (terminal)
```

### `oxicrypt_module`

| Function | Signature | Description |
|----------|-----------|-------------|
| `initialize_with_tests` | `(integrity: &[KatEntry], tests: &[KatEntry]) -> Result<(), Error>` | Run the integrity test then power-up KATs, transition to Operational |
| `initialize_with` | `(integrity: &[KatEntry], tests: &[KatEntry], profile: AlgorithmProfile, acceleration: Acceleration) -> Result<(), Error>` | The same, with an algorithm profile and the acceleration setting |
| `require_operational` | `() -> Result<(), Error>` | Guard — returns error if not Operational |
| `state` | `() -> State` | Current module state |
| `is_operational` | `() -> bool` | Convenience check |
| `acceleration` | `() -> Acceleration` | The acceleration setting in force |
| `secret_eq` | `(a: &[u8], b: &[u8]) -> Result<bool, Error>` | Compare two secret byte strings without an exit at the first difference; their lengths are not hidden |
| `enter_error_state` | `(reason: &'static str)` | Force terminal error state |

`secret_eq` is `oxi_secret_eq(a, b, len)` in C, which takes one length for
both strings and returns `0` when they are equal and `TagMismatch = 22` when
they differ, and `Module::secret_eq(a, b)` in the `oxicrypt` crate.

### The acceleration setting

Accelerated SHA-256, four-way Keccak, AES and GHASH code is
compiled into every build and is part of the validated configuration. The
module's acceleration setting, off by
default, selects it: `Acceleration::On` in `initialize_with`, or
`oxi_init_accel(profile, 1)` in C, turns it on for the life of the process. Each
accelerated implementation is self-tested at power-up and serves only after its
own self-test has passed. `oxicrypt_sha::IMPLEMENTATIONS` and
`oxicrypt_aes::IMPLEMENTATIONS` list the implementations of each operation, and
`implementation_status` says which one is selected. Results are the same under
either setting.

## Hash functions — `oxicrypt_sha`

### One-shot functions

| Function | Output | Standard |
|----------|--------|----------|
| `sha224(data)` | `[u8; 28]` | FIPS 180-4 |
| `sha256(data)` | `[u8; 32]` | FIPS 180-4 |
| `sha384(data)` | `[u8; 48]` | FIPS 180-4 |
| `sha512(data)` | `[u8; 64]` | FIPS 180-4 |
| `sha512_224(data)` | `[u8; 28]` | FIPS 180-4 |
| `sha512_256(data)` | `[u8; 32]` | FIPS 180-4 |
| `sha3_224(data)` | `[u8; 28]` | FIPS 202 |
| `sha3_256(data)` | `[u8; 32]` | FIPS 202 |
| `sha3_384(data)` | `[u8; 48]` | FIPS 202 |
| `sha3_512(data)` | `[u8; 64]` | FIPS 202 |

These return the digest by value and are for public input. For a secret,
each has an `_into` form, such as
`sha256_into(data: &[u8], out: &mut [u8; 32]) -> Result<(), Error>`, which
leaves `out` unchanged on an error.

### Streaming hashers

All hashers share the same interface:
`update(&mut self, data: &[u8])`,
`finalize_into(self, out: &mut [u8; N]) -> Result<(), Error>` and, for
public input, `finalize(self) -> Result<[u8; N], Error>`. The SHA-2 types are
built with `new() -> Result<Self, Error>`, and the SHA-3 types with
`new_224` to `new_512`.

Types: `Sha224`, `Sha256`, `Sha384`, `Sha512`, `Sha512_224`, `Sha512_256`,
`sha3::Sha3_224`, `sha3::Sha3_256`, `sha3::Sha3_384`, `sha3::Sha3_512`.

SHA-1 is not a service as a digest: `Sha1::new` and `sha1` return
`Error::AlgorithmRestricted` under every profile. HMAC-SHA-1 and the key
derivation over it use it internally.

## HMAC — `oxicrypt_hmac`

All 11 types share: `new(key: &[u8]) -> Result<Self, Error>`,
`update(&mut self, data: &[u8])`,
`finalize_into(self, out: &mut [u8; L]) -> Result<(), Error>`, which writes
the whole MAC, and `verify(self, mac: &[u8; L]) -> Result<(), MacError>`, which
checks a received one.

`new` accepts a key of 14 to 65,536 bytes and returns `Error::InvalidInput`
for any other: SP 800-131A Rev. 2 disallows a key under 112 bits for HMAC
generation. The same bounds apply to a key used with `verify`.

`verify` returns `MacError::Mismatch` when `mac` is not the MAC of the message
under the key, and `MacError::Module`, carrying an `oxicrypt_module::Error`,
when the module refuses the call. It verifies the whole MAC only, and does not
return the MAC it computed. `MacError` is non-exhaustive.

| Type | Output | Hash |
|------|--------|------|
| `HmacSha1` | 20 bytes | SHA-1 |
| `HmacSha224` | 28 bytes | SHA-224 |
| `HmacSha256` | 32 bytes | SHA-256 |
| `HmacSha384` | 48 bytes | SHA-384 |
| `HmacSha512` | 64 bytes | SHA-512 |
| `HmacSha512_224` | 28 bytes | SHA-512/224 |
| `HmacSha512_256` | 32 bytes | SHA-512/256 |
| `HmacSha3_224` | 28 bytes | SHA3-224 |
| `HmacSha3_256` | 32 bytes | SHA3-256 |
| `HmacSha3_384` | 48 bytes | SHA3-384 |
| `HmacSha3_512` | 64 bytes | SHA3-512 |

## XOF / SP 800-185 — `oxicrypt_xof`

SHAKE extendable-output functions (FIPS 202 §6.2) plus the SP 800-185
derived functions: cSHAKE, KMAC, KMACXOF, TupleHash, and ParallelHash.

### Rate constants

```rust
pub const SHAKE128_RATE: usize = 168;  // 256-bit capacity
pub const SHAKE256_RATE: usize = 136;  // 512-bit capacity
```

### SHAKE — one-shot

```rust
pub fn shake128<const OUT_LEN: usize>(data: &[u8]) -> Result<[u8; OUT_LEN], Error>;
pub fn shake256<const OUT_LEN: usize>(data: &[u8]) -> Result<[u8; OUT_LEN], Error>;
pub fn shake128_into(data: &[u8], out: &mut [u8]) -> Result<(), Error>;
pub fn shake256_into(data: &[u8], out: &mut [u8]) -> Result<(), Error>;
```

The first two return the output by value and are for public input; for a
secret, use the `_into` forms.

### SHAKE — streaming

`Shake128` and `Shake256` share the same XOF interface:

```rust
impl Shake128 {
    pub fn new() -> Result<Self, Error>;
    pub fn update(&mut self, data: &[u8]);
    pub fn finalize(&mut self);              // ends absorb phase
    pub fn squeeze(&mut self, out: &mut [u8]) -> Result<(), Error>; // may be called repeatedly
    pub fn into_reader(self) -> Result<Shake128Reader, Error>;      // ends absorb phase
}

impl Shake128Reader {
    pub fn squeeze(&mut self, out: &mut [u8]) -> Result<(), Error>; // may be called repeatedly
}
```

`squeeze` before `finalize`, and a call after `finalize` that absorbs or
finalizes again, return `Error::InvalidInput` from the squeeze. A
`Shake128Reader` or `Shake256Reader` can only squeeze, so the compiler
rejects those calls on it.

### Hash, HMAC and SHAKE through the C library

The C functions of `oxicrypt-ffi`, and the methods of the `oxicrypt` crate
that call them:

| C | `oxicrypt` crate |
|---|---|
| `oxi_sha224` … `oxi_sha3_512` | `Module::sha224` … `Module::sha3_512` by value, and `Module::sha224_into` … `Module::sha3_512_into` for a secret |
| `oxi_hmac_sha256`, `_sha384`, `_sha512`, `oxi_hmac_sha3_224` … `_512` | `Module::hmac_sha256` … `Module::hmac_sha3_512` |
| `oxi_hmac_sha256_verify`, and the same for each of the other six: 0 for the MAC, 22 for any other | `Module::hmac_sha256_verify` … `Module::hmac_sha3_512_verify`: `Ok(())` and `Error::TagMismatch` |
| `oxi_shake128`, `oxi_shake256`, 0 to 65,536 bytes of output | `Module::shake128`, `Module::shake256` |
| `OxiHash`: `oxi_sha224_new` … `oxi_sha3_512_new`, `oxi_hash_update`, `oxi_hash_finalize`, `oxi_hash_free` | `Module::hash(HashKind)`, `Hash::update`, `Hash::finalize`, `Drop` |
| `OxiHmac`: `oxi_hmac_sha256_new` … `oxi_hmac_sha3_512_new`, `oxi_hmac_update`, `oxi_hmac_finalize`, `oxi_hmac_verify`, `oxi_hmac_free` | `Module::hmac(HmacKind, key)`, `Hmac::update`, `Hmac::finalize`, `Hmac::verify`, `Drop` |
| `OxiShake`: `oxi_shake128_new`, `oxi_shake256_new`, `oxi_shake_update`, `oxi_shake_squeeze`, `oxi_shake_free` | `Module::shake(ShakeKind)`, `Shake::update`, `Shake::squeeze`, `Drop` |

A handle takes its message in parts and computes one digest, one MAC or one
output string. `finalize` ends a hash or HMAC handle. `oxi_hmac_verify` ends
an HMAC handle when it answers, when the message passed its length bound and
when the module fails during the call; its other refusals leave the handle as
it was. In the `oxicrypt` crate, `Hash::finalize`, `Hmac::finalize` and
`Hmac::verify` consume the handle whatever they return. The first squeeze ends the message of a SHAKE handle, whose next calls
return the next bytes.
Each function is refused whenever the module is not operational. The header
lists the codes of each C function in the order they are checked.

### cSHAKE (SP 800-185 §3)

```rust
// One-shot: n = function name, s = customization string.
pub fn cshake128<const OUT_LEN: usize>(data: &[u8], n: &[u8], s: &[u8]) -> Result<[u8; OUT_LEN], Error>;
pub fn cshake256<const OUT_LEN: usize>(data: &[u8], n: &[u8], s: &[u8]) -> Result<[u8; OUT_LEN], Error>;

// Streaming: CShake128 / CShake256.
impl CShake128 {
    pub fn new(n: &[u8], s: &[u8]) -> Result<Self, Error>;
    pub fn update(&mut self, data: &[u8]);
    pub fn finalize(&mut self);
    pub fn squeeze(&mut self, out: &mut [u8]);
}
```

### KMAC (SP 800-185 §4)

```rust
// One-shot: key, message, s = customization string.
pub fn kmac128<const TAG_LEN: usize>(key: &[u8], data: &[u8], s: &[u8]) -> Result<[u8; TAG_LEN], Error>;
pub fn kmac256<const TAG_LEN: usize>(key: &[u8], data: &[u8], s: &[u8]) -> Result<[u8; TAG_LEN], Error>;

// Streaming: Kmac128 / Kmac256 (fixed-length tag).
impl Kmac128 {
    pub fn new(key: &[u8], s: &[u8]) -> Result<Self, Error>;
    pub fn update(&mut self, data: &[u8]);
    pub fn finalize_into(&mut self, tag: &mut [u8]);
}
```

### KMACXOF (SP 800-185 §4.3.1)

Arbitrary-length output variant of KMAC.

```rust
pub fn kmacxof128<const OUT_LEN: usize>(key: &[u8], data: &[u8], s: &[u8]) -> Result<[u8; OUT_LEN], Error>;
pub fn kmacxof256<const OUT_LEN: usize>(key: &[u8], data: &[u8], s: &[u8]) -> Result<[u8; OUT_LEN], Error>;

// Streaming: KmacXof128 / KmacXof256.
impl KmacXof128 {
    pub fn new(key: &[u8], s: &[u8]) -> Result<Self, Error>;
    pub fn update(&mut self, data: &[u8]);
    pub fn finalize(&mut self);
    pub fn squeeze(&mut self, out: &mut [u8]);
}
```

### TupleHash (SP 800-185 §5)

Hashes a sequence of byte strings with unambiguous separation; each
`update` call adds one tuple element.

```rust
// TupleHash128 / TupleHash256 — fixed-length output.
impl TupleHash128 {
    pub fn new(s: &[u8]) -> Result<Self, Error>;
    pub fn update(&mut self, element: &[u8]);   // one tuple element per call
    pub fn finalize_into(&mut self, out: &mut [u8]);
}

// TupleHashXof128 / TupleHashXof256 — arbitrary-length output (§5.3.1).
impl TupleHashXof128 {
    pub fn new(s: &[u8]) -> Result<Self, Error>;
    pub fn update(&mut self, element: &[u8]);
    pub fn finalize(&mut self);
    pub fn squeeze(&mut self, out: &mut [u8]);
}
```

### ParallelHash (SP 800-185 §6)

`block_size` is the per-block byte length `B`.

```rust
// ParallelHash128 / ParallelHash256 — fixed-length output.
impl ParallelHash128 {
    pub fn new(block_size: usize, s: &[u8]) -> Result<Self, Error>;
    pub fn update(&mut self, data: &[u8]);
    pub fn finalize_into(&mut self, out: &mut [u8]);
}

// ParallelHashXof128 / ParallelHashXof256 — arbitrary-length output (§6.3.1).
impl ParallelHashXof128 {
    pub fn new(block_size: usize, s: &[u8]) -> Result<Self, Error>;
    pub fn update(&mut self, data: &[u8]);
    pub fn finalize(&mut self);
    pub fn squeeze(&mut self, out: &mut [u8]);
}
```

## AES — `oxicrypt_aes`

### Key types

One key type per mode, none `Clone`: `GcmKey`, `CcmKey`, `CbcKey`, `CtrKey`,
`XtsKey` and `KwKey` (KW and KWP), and `Tls13RecordKey` and `Tls12RecordKey` for
the GCM of TLS 1.3 and TLS 1.2 records. `new()` makes an empty key, which holds
no key bytes. A setter takes a 16-, 24- or 32-byte key, for `XtsKey` the 32 or
64 bytes of its two keys, or for a TLS record key a 16- or 32-byte key, is gated
on the mode's service for that size, expands the key where it lies and returns
`Result<(), Error>`.

| Setter | Key type | Sets |
|--------|----------|------|
| `set_key(&mut self, key)` | `GcmKey`, `CbcKey`, `CtrKey`, `KwKey` | The key; for `GcmKey`, a count of 0 and a limit of 2^32 encryptions |
| `set_key(&mut self, key, tag_len)` | `CcmKey` | The key and its tag length of 8, 10, 12, 14 or 16 bytes, with a count of 0 |
| `set_key(&mut self, key, data_unit_len)` | `XtsKey` | Key_1 then Key_2, which must differ, and the length of every data unit, 16 to 2^24 bytes |
| `set_key_with_count(&mut self, key, used)` | `GcmKey` | The key, with its count starting at `used` encryptions |
| `set_key_with_count(&mut self, key, tag_len, used)` | `CcmKey` | The key and its tag length, with its count starting at `used` block-cipher invocations |
| `set_key_with_limit(&mut self, key, limit)` | `GcmKey` | The key, with a limit of `limit` encryptions |
| `set_seal_key(&mut self, key, iv)` | `Tls13RecordKey` | A traffic key and its 12-byte IV value to seal with, at sequence number 0 |
| `set_open_key(&mut self, key, iv)` | `Tls13RecordKey` | The same to open with; the first record whose tag does not verify, or that verifies and holds no content type, closes the key |
| `set_open_key_skipping(&mut self, key, iv, skip_bytes)` | `Tls13RecordKey` | The same, for a server that skips rejected early data: until a record opens, up to `skip_bytes` bytes of records may fail to verify |
| `set_seal_key(&mut self, key, salt)` | `Tls12RecordKey` | A write key and its 4-byte salt to seal with, at sequence number 0 |
| `set_open_key(&mut self, key, salt)` | `Tls12RecordKey` | The same to open with; the first record whose tag does not verify closes the key |

A setter that refuses its arguments, the profile or the module state at the
call changes nothing: a key already set stays set, with its count, limit, tag
length, data unit length and sequence number as they were. After those checks it zeroizes the old key schedule,
expands the new one and reads the module state again; a module that failed
meanwhile leaves the key empty and the setter returns `NotOperational`. In an
operational module every mode function refuses an empty key with
`ModeError::Module(Error::InvalidInput)`, for empty input too; the module
state is checked first. `invocations()` (`GcmKey`, `CcmKey`), `tag_len()`
(`CcmKey`), `data_unit_len()` (`XtsKey`) and `records_left()`
(`Tls13RecordKey`, `Tls12RecordKey`) read 0 from an empty key.

Dropping a key zeroizes it where it lies. Moving a key after it is set may
leave a copy at the old address that nothing zeroizes, so put an empty key
where it will stay and set it there.

### Mode operations

| Function | Mode | Notes |
|----------|------|-------|
| `cbc_encrypt`, `cbc_decrypt` | CBC | 16-byte IV, block-aligned |
| `ctr` | CTR | 16-byte initial counter block, any length |
| `xts_encrypt`, `xts_decrypt` | XTS | One data unit of the key's data unit length, under its number, a `u128`; storage confidentiality only, with no authentication |
| `gcm_encrypt`, `gcm_decrypt` | GCM | Encrypt takes an `oxicrypt-drbg` DRBG as `drbg` and returns the 12-byte IV drawn from `drbg` and the 16-byte tag as `GcmSealed`; decrypt takes that IV and tag; at most 2^36 − 32 bytes of text and 2^61 − 1 of AAD |
| `ccm_encrypt`, `ccm_decrypt` | CCM | 7- to 13-byte nonce, the key's tag length; under a nonce of `n` bytes, a payload below 2^(8 · (15 − n)) bytes |
| `kw_wrap`, `kw_unwrap` | KW | SP 800-38F key wrap; multiples of 8 bytes, a plaintext of 2 to 2^54 − 1 semiblocks and a ciphertext of 3 to 2^54 |
| `kwp_wrap`, `kwp_unwrap` | KWP | Key wrap with padding; a plaintext of 1 to 2^32 − 8 bytes, and a ciphertext of 16 to 2^32 bytes that is a multiple of 8 |
| `kw_wrap_inverse`, `kw_unwrap_inverse`, `kwp_wrap_inverse`, `kwp_unwrap_inverse` | KW, KWP | The AES inverse cipher as the designated cipher function (SP 800-38F §5.1): a wrap runs the inverse cipher and an unwrap the forward cipher, with the same lengths |

A text, payload, plaintext or ciphertext over its limit is
`InvalidPayloadLength`, except that `ccm_decrypt` returns `TagMismatch`. An
empty CBC input is `InvalidPayloadLength` too. A KW
or KWP length that is too short, or that should be a multiple of 8 and is
not, is `LengthMismatch`, and so is an XTS input that is not of the key's data
unit length. An output buffer that is not the length the function writes is
`LengthMismatch`, with three exceptions: a KWP wrap and a record key refuse only
a shorter one, the CBC functions return `NotBlockAligned`, and `ccm_encrypt`
returns `InvalidTagLength` for its tag buffer.

Each mode function takes its mode's key and is gated on its mode's service
at the key's size; the KWP functions gate on the KWP service.

Each mode function reads the module state again after its last computation. In
a key unwrap that is the comparison or the integrity check. In `gcm_decrypt`
and `ccm_decrypt` it is the comparison of the tag when the tag is refused, and
the decryption that follows it when the tag is accepted. When the module has
failed it returns
`ModeError::Module(Error::NotOperational)`, in place of a success and of a
`TagMismatch`, and zeroizes the output, the tag buffer of `ccm_encrypt`
included; `gcm_encrypt` returns no IV and no tag. A module that fails at an
earlier block ends the call with the same error. The output is then zeroized,
or left as it was when nothing had been written to it; a KW or KWP function
zeroizes it in both cases. Every other error leaves the output as it was,
except that an unwrap zeroizes it on every error after the state, key and
profile checks. An invocation charged to a `GcmKey` or a `CcmKey` stays
charged. `cmac` and `cmac_verify` in `oxicrypt-cmac` make the same last
check, and `cmac` zeroizes the MAC it refuses to return.

### TLS 1.3 records

`Tls13RecordKey` protects the records of one direction of a TLS 1.3 connection
(RFC 8446 §5.2). The key holds the sequence number and builds every IV from it,
so the caller supplies no IV.

```rust
impl Tls13RecordKey {
    pub fn seal(&mut self, content_type: u8, content: &[u8], padding: usize, record_out: &mut [u8]) -> Result<usize, ModeError>;
    pub fn open(&mut self, record: &[u8], content_out: &mut [u8]) -> Result<(u8, usize), ModeError>;
    pub const fn records_left(&self) -> u64;
}
```

`seal` writes a whole record, header and tag included, and returns its length,
which is 22 bytes more than content and padding; the two together are at most
2^14 bytes. `open` takes a whole record, whose length field equals the length of
what follows the header, and returns the content type and the content length.
`content_out` is `record.len() - 21` bytes long or longer: it has room for the
content type and the padding.

A seal key seals 23,726,566 records, then returns `Error::KeyExhausted`. A key
also closes, and returns `KeyExhausted` from then on, when a seal fails after it
took its sequence number, when a tag does not verify (`TagMismatch`, unless the
key is still skipping early data), and when a record verifies and holds no
content type (`InvalidInput`). A key set for the other direction or by another
process is refused with `InvalidInput`. The rustdoc of the type lists what the
calling TLS implementation has to do, first of all never to set the same key
bytes to seal twice.

### TLS 1.2 records

`Tls12RecordKey` protects the records of one direction of a TLS 1.2 connection
(RFC 5246 §6.2.3.3, RFC 5288 §3). It differs from `Tls13RecordKey` in the record
format and in having no setter that tolerates a failed record: TLS 1.2 has no
case in which a receiver continues after one.

```rust
impl Tls12RecordKey {
    pub fn seal(&mut self, content_type: u8, content: &[u8], record_out: &mut [u8]) -> Result<usize, ModeError>;
    pub fn open(&mut self, record: &[u8], content_out: &mut [u8]) -> Result<(u8, usize), ModeError>;
    pub const fn records_left(&self) -> u64;
}
```

`seal` writes a whole record, header and tag included, and returns its length,
which is 29 bytes more than the content; the content is at most 2^14 bytes. Its
IV is the salt and the key's sequence number, and the record carries the number
as its 8 explicit bytes. `open` takes a whole record, whose length field equals
the length of what follows the header, and returns the content type of the
header and the content length. `content_out` is `record.len() - 29` bytes long
or longer. The IV of an open is the salt and the explicit bytes as received,
which may be other than the sequence number; the additional data holds the key's
own sequence number, so a replayed or reordered record does not verify.

A seal key has the limit of a TLS 1.3 one, 23,726,566 records, and a key closes
when a seal fails after it took its sequence number and at the first tag that
does not verify. TLS 1.2 has no key update: at the limit the caller runs a new
handshake and sets the new keys, or ends the connection.

### TLS records through the C library

`OxiAesTls13Key` and `OxiAesTls12Key` are the two record keys as opaque handles,
with six functions each. In the `oxicrypt` crate they are `AesTls13Key` and
`AesTls12Key`, with five methods of `Module` each.

| Function, for `v` either `tls13` or `tls12` | `oxicrypt` crate | Purpose |
|---|---|---|
| `oxi_aes_<v>_seal_key_new` | `Module::aes_<v>_seal_key` | A handle that seals, from the key and the IV value or salt |
| `oxi_aes_<v>_open_key_new` | `Module::aes_<v>_open_key` | A handle that opens; the TLS 1.3 one takes `skip_bytes`, 0 for every key but that of a server that skips rejected early data |
| `oxi_aes_<v>_seal` | `Module::aes_<v>_seal` | One record from content, type and, for TLS 1.3, padding |
| `oxi_aes_<v>_open` | `Module::aes_<v>_open` | The content of one record, its type and its length |
| `oxi_aes_<v>_key_records_left` | `Module::aes_<v>_records_left` | The records the key can still seal or open |
| `oxi_aes_<v>_key_free` | `Drop` | Zeroize and release the handle; NULL is accepted |

Limits and closing are those of `Tls13RecordKey` and `Tls12RecordKey`. A handle
serves one call at a time, and a call that finds it in use returns `Busy = 32` and
changes nothing; the types of the `oxicrypt` crate cannot be shared between
threads, so none of its calls does. A handle that another process built returns
`InvalidInput = 5`. A buffer that is too short returns `BufferTooSmall = 11`, from
the C functions and in the `oxicrypt` crate, where the functions of
`oxicrypt-aes` return `LengthMismatch`.

### ECB

`ecb_encrypt` and `ecb_decrypt`, over the hidden `EcbKey`, compile only with
the default-off `testing-interfaces` feature, for the ACVP tests and the
benchmarks. No shipped build enables it, and ECB is not a service.

### Error type

`ModeError`: `NotBlockAligned`, `InvalidIvLength`, `TagMismatch`,
`LengthMismatch`, `InvalidNonceLength`, `InvalidTagLength`,
`InvalidPayloadLength`, `InvalidAadLength`, `Rbg`, `RbgTooWeak`, `Module`.

## DRBG — `oxicrypt_drbg`

### Types

CTR_DRBG: `CtrDrbgAes128`, `CtrDrbgAes192`, `CtrDrbgAes256`.
Hash_DRBG: `HashDrbgSha256`, `HashDrbgSha384`, `HashDrbgSha512`.
HMAC_DRBG: `HmacDrbgSha256`, `HmacDrbgSha384`, `HmacDrbgSha512`.

### Common operations

The module seeds every instance from its own entropy source; no method
in a default build takes an entropy input.

| Method | Signature | Description |
|--------|-----------|-------------|
| `new` | `() -> Self` | An uninstantiated instance |
| `instantiate_from_module` | `(&mut self, personalization: &[u8]) -> Result<(), Error>` | Zeroize any earlier state, draw the entropy input and nonce from the module and build the state in place (CTR_DRBG: `use df`); a failed draw leaves the instance uninstantiated |
| `reseed_from_module` | `(&mut self, additional_input: &[u8]) -> Result<(), Error>` | Draw fresh entropy from the module and reseed |
| `generate` (Hash_DRBG, HMAC_DRBG) | `(&mut self, additional_input: Option<&[u8]>, out: &mut [u8]) -> Result<(), DrbgError>` | Fill `out` with random bytes |
| `generate_df` (CTR_DRBG) | `(&mut self, additional_input: Option<&[u8]>, out: &mut [u8]) -> Result<(), DrbgError>` | Fill `out`, additional input through `Block_Cipher_df` |
| `uninstantiate` | `(&mut self)` | Zeroize and reset |

An instance seeded by the module reseeds itself from the module before the
first generate that follows 2^17 bits (16,384 bytes) of output since it was
last seeded (SP 800-90C §5.3), and when its reseed counter reaches the
SP 800-90A reseed interval of 2^48 requests, given by Table 2 for Hash_DRBG
and HMAC_DRBG and by Table 3 for CTR_DRBG. A request that crosses the output limit
completes. If the reseed's draw returns `Busy`, so does the generate, and the
instance is unchanged. An instance seeded by the module records the process
id; in another process, as after `fork`, `generate`, `fill` and
`reseed_from_module` zeroize its state and return `Uninstantiated` until it
is instantiated again. The forms that
take a caller's entropy input (`instantiate`, `reseed` and `generate_pr`
for Hash_DRBG and HMAC_DRBG; `instantiate_df`, `instantiate_no_df`,
`reseed_df`, `reseed_no_df`, `generate_df_pr` and `generate_no_df_pr`
for CTR_DRBG), and CTR_DRBG's `generate_no_df`, which runs without the
derivation function, exist only behind the default-off
`testing-interfaces` feature, for the CAVP tests.

`HmacAlg`, `HashAlg` and `CipherFactory`, the traits the DRBG types are
generic over, are sealed: their only implementations are the nine
algorithm types of `oxicrypt_drbg`. `oxicrypt_module::Rbg` requires a
hidden marker trait whose name says that an implementation outside the
oxicrypt workspace is not approved; a service is approved only when the
`Rbg` it takes is one of the nine DRBGs, seeded by the module.

### Error type

`DrbgError`: `Uninstantiated`, `ReseedRequired`, `InputTooLong`,
`InvalidSeedLength`, `EntropyInputTooShort`, `RequestTooLong`, and
`Module(Error)` for a module-level refusal. The module-seeded instantiate
and reseed return the module's `Error` directly.

## RSA — `oxicrypt_rsa`

### Key construction

| Method | Description |
|--------|-------------|
| `RsaPrivateKey2048::from_components(n, e, d)` | Import key (runs PCT) |
| `RsaPrivateKey2048::from_components_crt(n, e, d, p, q, dp, dq, qinv)` | Import CRT form |
| `RsaPrivateKey2048::generate(drbg, e)` | FIPS 186-5 keygen |

### Signing

| Method | Standard |
|--------|----------|
| `sign_pkcs1_v15_sha256(msg)` | RSASSA-PKCS1-v1_5 + SHA-256 |
| `sign_pss_sha256(drbg, msg)` | RSASSA-PSS + SHA-256 (DRBG salt) |
| `sign_pss_sha256_with_salt(msg, salt)` | RSASSA-PSS + SHA-256 (explicit salt) |

### Verification (free functions)

| Function | Standard |
|----------|----------|
| `pkcs1_v15_verify_2048(hash, n, e, message, signature)`, and the same for `_3072` and `_4096` | RSASSA-PKCS1-v1_5; the whole encoded message is compared, with NULL parameters |
| `pss_verify_2048(hash, n, e, message, signature)`, and the same for `_3072` and `_4096` | RSASSA-PSS with MGF1 over the same hash and a salt of exactly the hash's length |

`hash` is `RsaHash::Sha256`, `Sha384` or `Sha512`. Each function returns
`Ok(())`, `SignatureError::Mismatch` for a signature that does not verify, or
`SignatureError::Module` with the module's refusal: `InvalidInput` for an even
`e` or one below 65537, an even modulus or one without its top bit, a
signature that is not below the modulus, or a message longer than the hash
accepts. CNSA 1.0 and Migration admit SHA-384
at 3072 and 4096 bits and no other combination; CNSA 2.0 admits none.

`pkcs1_v15_verify_2048_internal`, `pss_verify_2048_internal` and the same for
`_3072_` and `_4096_` are these functions without the profile check. They
compile only with the default-off `testing-interfaces` feature, for the ACVP
tests. No shipped build enables it.

### Verification with the `oxicrypt` crate

| Function | Description |
|----------|-------------|
| `Module::rsa_pkcs1_v15_verify_2048(hash, n, e, message, signature)`, and the same for `_3072` and `_4096` | RSASSA-PKCS1-v1_5, by the signed library |
| `Module::rsa_pss_verify_2048(hash, n, e, message, signature)`, and the same for `_3072` and `_4096` | RSASSA-PSS, by the signed library |

`hash` is the crate's own `RsaHash`, with the same three values. Each method
returns `Ok(())`, `Error::SignatureInvalid` for a signature that does not
verify, `Error::InvalidInput` for the key, signature and message that the free
functions above refuse with it, or another `Error` for the library's refusal,
such as `Error::AlgorithmRestricted`.

### OAEP encryption

| Function | Standard |
|----------|----------|
| `rsa_oaep_encrypt_2048_sha256(n, e, plaintext, ciphertext)` | RSAES-OAEP + SHA-256 |

## ECDSA P-256 — `oxicrypt_ecdsa`

### Key handle

| Method | Description |
|--------|-------------|
| `EcdsaP256PrivateKey::generate(drbg)` | Keygen with rejection sampling + PCT |
| `EcdsaP256PrivateKey::from_bytes(drbg, d)` | Import scalar + PCT |
| `sign_sha256(drbg, msg)` | Sign with DRBG-sampled k |
| `public_key()` | 65-byte SEC1 uncompressed public key |

### Free functions

| Function | Description |
|----------|-------------|
| `verify(pk, msg, sig)` | Verify ECDSA-P256-SHA256 signature: `Ok(())`, `SignatureError::Mismatch`, or `SignatureError::Module` with the module's refusal, `InvalidInput` for an invalid key or signature encoding |
| `derive_public_key(d)` | Compute Q = d * G |

P-384 has the same functions in the module `p384_ecdsa`, with SHA-384, and
its key handle `EcdsaP384PrivateKey`, which signs with `sign_sha384`, is also
at the crate root.

`sign_with_k`, which takes the per-message secret from the caller,
`verify_internal`, which is `verify` without the profile check,
`validate_public_key`, which validates a public key alone, and
`private_scalar`, which reads a private key, compile only with the
default-off `testing-interfaces` feature, for the ACVP tests, as do the two
functions the constant-time harness measures. No shipped build enables it.

### Verification with the `oxicrypt` crate

| Function | Description |
|----------|-------------|
| `Module::ecdsa_p256_verify(public_key, message, signature)`, `Module::ecdsa_p384_verify(...)` | `Ok(())`, `Error::SignatureInvalid` for a signature that does not verify, or `Error::InvalidInput` for an invalid key or an `r` or `s` out of range |
| `ecdsa_p256_signature_from_der(der)`, `ecdsa_p384_signature_from_der(der)` | The raw signature `r \|\| s` from the DER form TLS and certificates carry; `Error::InvalidInput` for any but the shortest encoding |
| `ecdsa_p256_signature_to_der(raw)`, `ecdsa_p384_signature_to_der(raw)` | The DER form of a raw signature |

The DER functions run outside the module and call no C function.

## Ed25519 — `oxicrypt_eddsa`

### Key handle

| Method | Description |
|--------|-------------|
| `Ed25519PrivateKey::generate(drbg)` | Keygen + PCT |
| `Ed25519PrivateKey::from_seed(drbg, seed)` | Import 32-byte seed + PCT |
| `sign(msg)` | Deterministic sign (RFC 8032) |
| `public_key()` | 32-byte compressed Edwards point |

### Free function

| Function | Description |
|----------|-------------|
| `verify(pk, msg, sig)` | Verify Ed25519 signature |

## ECDH P-256 and P-384 — `oxicrypt_ecdh`

| Function | Description |
|----------|-------------|
| `generate_keypair_p256(rbg)`, `generate_keypair_p384(rbg)` | The private key of one key agreement, `EcdhP256PrivateKey` or `EcdhP384PrivateKey`, which gives no access to its bytes, and the public key for the peer |
| `compute_shared_secret_p256(key, peer_public_key)`, `compute_shared_secret_p384(key, peer_public_key)` | SP 800-56A Rev. 3 §5.7.1.2: the shared secret `Z` as `SharedSecretP256` or `SharedSecretP384`, read with `as_bytes()` and zeroized on drop; takes the key by value and destroys it |

In the `oxicrypt` crate, `Module::ecdh_p256_generate(drbg)` and
`Module::ecdh_p384_generate(drbg)` return an `EcdhP256PrivateKey` or
`EcdhP384PrivateKey` with the public key. `ecdh_shared_secret(peer_public_key)`
on that key consumes it and returns an `EcdhP256SharedSecret` or
`EcdhP384SharedSecret`, zeroized on drop.

## KDF — `oxicrypt_kdf`

Each function is gated on its own service identifier, one per family and
hash, and zeroizes its output on any error after its entry checks.

### PBKDF2

| Method | Description |
|--------|-------------|
| `Pbkdf2HmacSha256::derive(password, salt, iterations, out)` | SP 800-132 / RFC 8018, over each of the 11 HMAC hashes; refuses a password under 10 bytes, a salt under 16 bytes, fewer than 1,000 iterations and an output under 14 bytes |

### KBKDF (SP 800-108)

| Method | Description |
|--------|-------------|
| `Sp800_108CounterHmacSha256::derive(key, label, context, out)` | Counter mode |
| `Sp800_108FeedbackHmacSha256::derive(key, iv, label, context, out)` | Feedback mode; the IV is exactly the HMAC output length |
| `Sp800_108DoublePipelineHmacSha256::derive(key, label, context, out)` | Double-pipeline mode |

Each mode exists over all 11 HMAC hashes, refuses a key under 14 bytes, a
label containing `0x00`, an empty output and an output over 536,870,911
bytes.

### HKDF

| Method | Description |
|--------|-------------|
| `HkdfSha256::derive(salt, ikm, info, okm)` | The HKDF service (SP 800-56C Rev. 2 §5.1), extract then expand in one call, over 10 hashes (no SHA-1) |
| `HkdfSha256::extract(salt, ikm, prk_out)`, `HkdfSha256::expand(prk, info, okm)` | The two steps, for the TLS 1.3 key schedule only, gated on the TLS 1.3 KDF service; SHA-256 and SHA-384 only, refused under the CNSA profiles |

## ML-KEM — `oxicrypt_ml_kem`

Lattice-based key encapsulation (FIPS 203). Three parameter sets, each in
its own module: `ml_kem_512`, `ml_kem_768`, `ml_kem_1024`. The crate root
re-exports `keygen`, `keygen_with_seed`, `expand_key`, `encapsulate`,
`decapsulate`, `check_encapsulation_key`, `check_decapsulation_key` and the
constants (`EK_LEN`, `DK_LEN`, `CT_LEN`, `SEED_LEN`, `SHARED_SECRET_LEN`)
of `ml_kem_1024`.

### Free functions (per variant module)

| Function | Signature |
|----------|-----------|
| `keygen` | `<R: Rbg>(rbg: &mut R) -> Result<([u8; EK_LEN], [u8; DK_LEN]), Error>` |
| `keygen_with_seed` | `<R: Rbg>(rbg: &mut R) -> Result<(Zeroizing<[u8; 64]>, [u8; EK_LEN], [u8; DK_LEN]), Error>` |
| `expand_key` | `(d: &[u8; SEED_LEN], z: &[u8; SEED_LEN]) -> Result<([u8; EK_LEN], [u8; DK_LEN]), Error>` |
| `encapsulate` | `<R: Rbg>(ek: &[u8; EK_LEN], rbg: &mut R) -> Result<([u8; SHARED_SECRET_LEN], [u8; CT_LEN]), Error>` |
| `decapsulate` | `(dk: &[u8; DK_LEN], ct: &[u8; CT_LEN]) -> Result<[u8; SHARED_SECRET_LEN], Error>` |

`Rbg` is `oxicrypt_module::Rbg`, which every DRBG of `oxicrypt_drbg`
implements; `Zeroizing` is `oxicrypt_zeroize::Zeroizing`. `keygen` draws
`d` and then `z` from `rbg` inside the module, and `encapsulate` draws
`m`; both refuse an RBG below the parameter set's strength (128 bits for
ML-KEM-512, 192 for ML-KEM-768, 256 for ML-KEM-1024) with `RbgTooWeak`
before any draw. `keygen_with_seed` also returns `d ‖ z`, and
`expand_key` rebuilds the pair from it. The three key-generation
functions run a pairwise consistency test on the pair and return
`ConditionalTestFailed`, with the module in its error state, if it fails.
Key pairs are `(ek, dk)`, the encapsulation (public) key first;
`encapsulate` returns `(shared_secret, ciphertext)`.

### Constants (per variant module)

```rust
pub const SEED_LEN: usize = 32;            // d, z, m length
pub const SHARED_SECRET_LEN: usize = 32;
// Variant-dependent (ML-KEM-512 / 768 / 1024):
pub const EK_LEN: usize;   // 800  / 1184 / 1568
pub const DK_LEN: usize;   // 1632 / 2400 / 3168
pub const CT_LEN: usize;   // 768  / 1088 / 1568
```

## ML-DSA — `oxicrypt_ml_dsa`

Lattice-based digital signatures (FIPS 204). Modules `ml_dsa_44`,
`ml_dsa_65`, `ml_dsa_87`; the crate root re-exports `keygen`,
`keygen_with_seed`, `expand_key`, `sign`, `verify`, `verify_internal` and
the constants of `ml_dsa_87`.

### Free functions (per variant module)

| Function | Signature |
|----------|-----------|
| `keygen` | `<R: Rbg>(rbg: &mut R) -> Result<([u8; PK_LEN], [u8; SK_LEN]), Error>` |
| `keygen_with_seed` | `<R: Rbg>(rbg: &mut R) -> Result<(Zeroizing<[u8; SEED_LEN]>, [u8; PK_LEN], [u8; SK_LEN]), Error>` |
| `expand_key` | `(xi: &[u8; SEED_LEN]) -> Result<([u8; PK_LEN], [u8; SK_LEN]), Error>` |
| `sign` | `(sk: &[u8; SK_LEN], message: &[u8], ctx: &[u8]) -> Result<[u8; SIG_LEN], Error>` |
| `verify` | `(pk: &[u8; PK_LEN], message: &[u8], ctx: &[u8], sig: &[u8; SIG_LEN]) -> Result<(), Error>` |

`Rbg` is `oxicrypt_module::Rbg` and `Zeroizing` is
`oxicrypt_zeroize::Zeroizing`. `keygen` draws the 32-byte seed ξ from
`rbg` inside the module and refuses an RBG below the parameter set's
strength (192 bits for ML-DSA-44 and ML-DSA-65, 256 for ML-DSA-87) with
`RbgTooWeak` before any draw. `keygen_with_seed` also returns ξ, and
`expand_key` rebuilds the pair from it. The three key-generation
functions run a pairwise consistency test on the pair and return
`ConditionalTestFailed`, with the module in its error state, if it fails.
Key pairs are `(pk, sk)`, the public key first. `sign` / `verify`
implement the external FIPS 204 §5.2 API and frame the message as
`M' = 0x00 || |ctx| || ctx || M`; pass `ctx = b""` for the spec-default
(X.509 / CMS / OpenSSL 3.5) shape.

### Constants (per variant module)

```rust
pub const SEED_LEN: usize = 32;
// Variant-dependent (ML-DSA-44 / 65 / 87):
pub const PK_LEN: usize;   // 1312 / 1952 / 2592
pub const SK_LEN: usize;   // 2560 / 4032 / 4896
pub const SIG_LEN: usize;  // 2420 / 3309 / 4627
```

## SLH-DSA — `oxicrypt_slh_dsa`

Stateless hash-based signatures (FIPS 205). Twelve parameter-set modules:
`slh_dsa_{sha2,shake}_{128,192,256}{s,f}`. The crate root re-exports
`keygen`, `keygen_from_seed`, `sign`, `verify`, `verify_internal` and the
constants `PK_LEN`, `SK_LEN` and `SIG_LEN` of `slh_dsa_sha2_256s`.
CNSSP-15 lists no SLH-DSA parameter set, so all twelve are permitted under
the Unrestricted profile only.

### Free functions (per variant module)

| Function | Signature |
|----------|-----------|
| `keygen` | `<R: Rbg>(rbg: &mut R) -> Result<([u8; PK_LEN], [u8; SK_LEN]), Error>` |
| `keygen_from_seed` (deprecated) | `(xi: &[u8]) -> Result<([u8; PK_LEN], [u8; SK_LEN]), Error>` |
| `sign` | `(sk: &[u8], message: &[u8], ctx: &[u8]) -> Result<[u8; SIG_LEN], Error>` |
| `verify` | `(pk: &[u8], message: &[u8], ctx: &[u8], signature: &[u8]) -> Result<(), Error>` |

`Rbg` is `oxicrypt_module::Rbg`, which every DRBG of `oxicrypt_drbg`
implements. `keygen` is FIPS 205 §10.1 Algorithm 21: it refuses an RBG
below `8 * N` bits of strength (128, 192 or 256 bits) with `RbgTooWeak`
before any draw, then draws `SK.seed`, `SK.prf` and `PK.seed` from `rbg`
inside the module, `N` bytes each; a failed draw returns `Error::Rbg`.
No seed is returned apart from the private key, which holds all three.
`keygen_from_seed` is deprecated: it takes the three seeds from the caller
as `xi`, exactly `3 * N` bytes (`SK.seed || SK.prf || PK.seed`), and is not
the approved key generation service. Both run a pairwise consistency test
on the pair, comparing the `PK.seed || PK.root` held in the private key
with the public key, and return `ConditionalTestFailed`, with the module in
its error state, if it fails. Key pairs are `(pk, sk)`, the public key
first. `sign` / `verify` implement the external FIPS 205 §10.2.1 / §10.3
API (Algorithms 22 and 24) with the same `M' = 0x00 || |ctx| || ctx || M`
framing as ML-DSA (`ctx = b""` for the spec default). `sign` is the
deterministic variant.

`keygen_internal` and `sign_internal`, the FIPS 205 §9.1 and §9.2 forms
that take their random values from the caller, compile only with the
default-off `testing-interfaces` feature, which no shipped build enables.

### Constants (per variant module)

```rust
pub const N: usize;        // 16 (128*) / 24 (192*) / 32 (256*)
pub const PK_LEN: usize;   // = 2 * N
pub const SK_LEN: usize;   // = 4 * N
pub const SIG_LEN: usize;  // param-set dependent (e.g. 29 792 for SHA2-256s)
```

## LMS — `oxicrypt_lms`

Leighton-Micali hash-based signature verification (SP 800-208 /
RFC 8554), over every (LMS, LM-OTS) parameter pair SP 800-208 approves:
the SHA-256 sets of §4.1, the SHA-256/192 sets of §4.2, the SHAKE256/256
sets of §4.3 and the SHAKE256/192 sets of §4.4.

### Verification only

This crate verifies signatures and does nothing else. SP 800-208 §8.1
confines LMS key generation and signature generation to hardware modules
at FIPS 140-3 Level 3 physical security or higher, and FIPS 140-3 IG C.N
resolutions 9 and 6 place them beyond a software module's reach as either
an approved or a non-approved service. §8.2 places no such restriction on
verification. The signing keys for the signatures verified here are
produced elsewhere, in practice by a hardware module.

There is no private key type and no secret material: a verifier reads
only the public key, the message and the signature.

Each (LMS, LM-OTS) parameter pair lives in its own module
`lms_<family>_m<N>_h<H>_w<W>` over family ∈ {`sha256`, `shake`},
N ∈ {24, 32}, H ∈ {5, 10, 15, 20, 25}, W ∈ {1, 2, 4, 8} (80 pairs). The
crate root re-exports `verify` and the constants of the
`lms_sha256_m32_h10_w4` pair, and holds `verify_any`, which verifies
under whichever pair the public key names.

### Free functions (per pair module)

| Function | Signature |
|----------|-----------|
| `verify` | `(public_key: &[u8; PUBLIC_KEY_LEN], message: &[u8], signature: &[u8; SIGNATURE_LEN]) -> Result<(), Error>` |

`verify` returns `Ok(())` for a valid signature and
`Err(Error::InvalidInput)` for an invalid one, plus the module-gating
errors when the module is not operational or the active algorithm profile
blocks the pair's `Lms…Verify` service.

### Verifying under the pair the public key names

| Function | Signature |
|----------|-----------|
| `verify_any` | `(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), VerifyAnyError>` |

`verify_any` reads the LMS and LM-OTS typecodes from the first 8 bytes of
the public key and calls the `verify` of the pair module carrying them,
which gates on that pair's own `Lms…Verify` service. It returns:

| Result | Meaning |
|--------|---------|
| `Ok(())` | The signature verifies under the named pair. |
| `Err(VerifyAnyError::Unroutable)` | The input names no pair: the key is shorter than 8 bytes, its typecode pair is not one of the 80, or the key or signature length is not the named pair's. No verifier ran. |
| `Err(VerifyAnyError::VerificationFailed)` | The named pair's verifier rejected the signature. |
| `Err(VerifyAnyError::Module(e))` | The module gate refused the named pair's service. |

### Constants (per pair module)

```rust
pub const N: usize;              // hash output length, 24 or 32
pub const H: usize;              // tree height
pub const W: u32;                // Winternitz parameter
pub const LMS_TYPE: u32;         // LMS typecode
pub const LMOTS_TYPE: u32;       // LM-OTS typecode
pub const MAX_SIGNATURES: u32;   // 2^H
pub const OTS_SIG_LEN: usize;
pub const SIGNATURE_LEN: usize;
pub const PUBLIC_KEY_LEN: usize; // 24 + N
```

### Power-up self-test

`oxicrypt_lms::KATS` holds four known-answer verification self-tests,
one per hash adapter (SHA-256 with N = 32 and N = 24, SHAKE256 with
N = 32 and N = 24), each on the pair's H = 5, W = 1 instance. Each
verifies a NIST ACVP sigVer vector marked valid and rejects one marked
invalid.

## XMSS — `oxicrypt_xmss`

eXtended Merkle Signature Scheme (SP 800-208 / RFC 8391), parameter set
XMSS-SHA2_10_256 (SHA-256, tree height 10 = 1024 signatures).

### Verification only

This crate verifies signatures and does nothing else. SP 800-208 §8.1
confines XMSS key generation and signature generation to hardware modules
at FIPS 140-3 Level 3 physical security or higher, and FIPS 140-3 IG C.N
resolutions 9 and 6 place them beyond a software module's reach as either
an approved or a non-approved service. §8.2 places no such restriction on
verification. The signing keys for the signatures verified here are
produced elsewhere, in practice by a hardware module.

It follows that there is no private key type and no secret material: a
verifier reads only the public key, the message and the signature.

### Free functions

| Function | Signature |
|----------|-----------|
| `verify` | `(public_key: &[u8; PUBLIC_KEY_LEN], message: &[u8], signature: &[u8; SIGNATURE_LEN]) -> Result<(), Error>` |

`verify` returns `Ok(())` for a valid signature and
`Err(Error::InvalidInput)` for an invalid one, plus the module-gating
errors when the module is not operational or the active algorithm profile
blocks the service.

### Constants

```rust
pub const SIGNATURE_LEN: usize = 2500;   // idx(4) + r(32) + wots(67*32) + auth(10*32)
pub const PUBLIC_KEY_LEN: usize = 68;    // OID(4) + root(32) + PUB_SEED(32)
```

## DH-3072 — `oxicrypt_dh`

Finite-field Diffie-Hellman key agreement over RFC 3526 Group 15
(3072-bit MODP group, generator `g = 2`), per SP 800-56Ar3. Keys and the
shared secret are all 384-byte big-endian values.

### Free functions

| Function | Signature |
|----------|-----------|
| `generate_keypair_3072` | `(drbg: &mut HmacDrbgSha256) -> Result<([u8; KEY_BYTES], [u8; KEY_BYTES]), Error>` |
| `compute_shared_secret_3072` | `(x_bytes: &[u8; KEY_BYTES], y_bytes: &[u8; KEY_BYTES]) -> Result<[u8; KEY_BYTES], Error>` |

`compute_shared_secret_3072` checks that the peer's public key lies in
[2, p − 2], the partial validation of SP 800-56A Rev. 3 §5.6.2.3.2, which is
enough for an ephemeral key alone. Validate a static peer key in full
(§5.6.2.3.1) before you pass it: the module does not.

`generate_keypair_3072` returns `(private_key, public_key)` = `(x, y)`
where `y = g^x mod p`. `compute_shared_secret_3072` computes
`Z = y_B^{x_A} mod p` (the caller's private key `x`, the peer's public
key `y`); the returned `Z` is raw and must be fed into an SP 800-56Cr2
extractor / KDF before use as keying material. HKDF takes all 384 bytes.
TLS 1.2 takes, as its pre-master secret, `Z` without its leading zero
bytes, which the caller strips (RFC 5246 §8.1.2). `drbg` is an
`oxicrypt_drbg::hmac::HmacDrbgSha256`.

### Constant

```rust
pub const KEY_BYTES: usize = 384;   // private key, public key, and shared secret
```

## Module-gate pattern

Every approved service entry point, such as `Sha256::new` or `sha256`,
calls `require_operational()` internally. If the module is not in the
`Operational` state, the function returns
`Err(Error::NotOperational { current })` without performing any
cryptographic computation. A method that releases output from an object
built earlier, such as `Sha256::finalize`, calls
`require_self_test_started()` instead, which admits `Operational`, and
`SelfTest` only on the thread running the power-up self-tests; otherwise
it returns the same error and releases no output.

```rust
// This pattern is enforced by the library — you don't need to check manually:
pub fn sha256(data: &[u8]) -> Result<[u8; 32], Error> {
    require_operational()?;  // <-- automatic gate
    // ... compute hash ...
}
```
