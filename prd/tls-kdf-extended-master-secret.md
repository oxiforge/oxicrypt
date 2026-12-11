# TLS key derivation offers what NIST defines and tests

Status: approved, with its acceptance criteria in `ISA.md`, by the merge of the pull request that adds this file.

## Terms

- **Approved-service gate.** The two checks every approved function makes before it does anything: the module is in its operational state, and the active algorithm profile admits the service.
- **Algorithm profile.** The set of services the module will run, chosen once at initialisation and fixed for the life of the process: `Unrestricted`, `Cnsa1`, `Cnsa2` or `Migration`. The last three restrict the module to the algorithms of the Commercial National Security Algorithm suites.
- **Service identifier.** A variant of `oxicrypt_module::Service`. The profile check is made against it, and a refusal carries it.
- **Zeroizing type.** A type that overwrites its bytes with zeros when it is dropped.
- **`H`.** The output length of the hash in use: 32 bytes for SHA-256, 48 for SHA-384, 64 for SHA-512.
- **PRF.** The TLS 1.2 pseudorandom function of RFC 5246 §5, built on HMAC.
- **Key block.** The bytes TLS 1.2 derives from the master secret and cuts into the session's MAC keys, encryption keys and IVs (RFC 5246 §6.3).
- **CAVP.** NIST's Cryptographic Algorithm Validation Program, which tests algorithm implementations through ACVP, the Automated Cryptographic Validation Protocol.

## Problem

`oxicrypt-tls-kdf` holds the TLS 1.2 and TLS 1.3 key derivation functions. Four things in it do not meet FIPS 140-3 Implementation Guidance (IG) D.Q, C.B and 10.3.A, or SP 800-135 Rev. 1 §4.2.2, and a fifth keeps the approved TLS 1.2 service out of the validated library.

- `tls12_master_secret` derives the TLS 1.2 master secret without the extended master secret of RFC 7627, behind the approved-service gate. IG D.Q states that a new validation "shall use the extended master secret in the TLS 1.2 KDF", and that a version of the TLS 1.2 KDF "not tested by the CAVP ... shall not be used in the approved mode".
- `tls12_prf` takes any label. With the label `"master secret"` it returns that same output through the gate.
- Every public function accepts any of eleven HMACs, SHA-1 and SHA-3 included. SP 800-135 Rev. 1 §4.2.2 approves the TLS 1.2 KDF when "P_HASH uses either SHA-256, SHA-384 or SHA-512". IG C.B requires, for SP 800-135 KDFs, that "every implemented combination for which CAVP testing exists" be tested, and closes: an implementation "that is not either CAVP tested or vendor affirmed (if permitted by an IG) shall not be used in an approved mode of operation". ACVP offers SHA2-256, SHA2-384 and SHA2-512 for TLS 1.2 and SHA2-256 and SHA2-384 for TLS 1.3, and no other hash.
- The C library exports no TLS 1.2 function. The validated module is the signed shared library, so the TLS 1.2 service the Security Policy lists cannot be reached in it.
- The TLS 1.2 power-up self-test runs the label `"master secret"`. IG 10.3.A Note20 requires the TLS 1.2 KDF to have its own self-test, and GeneralNote5 requires self-tests to "be performed on algorithms and parameters ... that are used by an approved service". No approved function will derive anything with that label.

## User outcomes

1. **A TLS library author using the signed library from C** derives the TLS 1.2 extended master secret and the key block with HMAC-SHA-256, HMAC-SHA-384 or HMAC-SHA-512, through six functions. Each call either fills its output and returns `0`, or returns a code that says why and leaves no derived bytes in the output.
2. **A Rust developer using the `oxicrypt` crate**, which calls the signed library, makes the same six derivations and the four existing TLS 1.3 derivations through safe functions that return zeroizing types and Rust errors, with no `unsafe` in their own code.
3. **A Rust developer who builds the module's crates into a program** cannot compile a TLS derivation over a hash NIST does not test, and finds no function that derives a master secret without the extended master secret.
4. **An operator or auditor reading the Security Policy** sees one approved-service row per TLS version and hash, each matching one tested combination; the statement that the module supports the RFC 7627 form of the TLS 1.2 KDF and not the RFC 5246 form; and the restriction that each function is used only within its own TLS version's protocol.
5. **A caller refused by an algorithm profile** can tell which service was refused. A caller of `oxicrypt-tls-kdf` gets `AlgorithmRestricted` carrying the identifier, which prints as, for example, `TLS 1.3 KDF (HMAC-SHA-384)`. A caller of the C library or the `oxicrypt` crate gets the code `6` or `Error::AlgorithmRestricted`, and the contract of the function it called names the one service that function is gated on.

## What changes

### Rust interface of `oxicrypt-tls-kdf`

| Item | Before | After |
|---|---|---|
| `tls12_master_secret`, `tls12_master_secret_internal` | public | removed |
| `tls12_prf` | public, any label | removed |
| `tls12_prf_internal` | public, any label | private to the crate |
| `tls12_extended_master_secret` | returns the master secret and fills a key block | writes the master secret to `master_secret_out` |
| `tls12_extended_master_secret_internal` | same, without the gate | writes the master secret to `master_secret_out`, without the gate |
| `tls12_key_expansion`, `tls12_key_expansion_internal` | none | fill a key block from a master secret and the two randoms |
| `tls13_hkdf_expand_label`, `tls13_derive_secret` and their `_internal` forms | any HMAC | HMAC-SHA-256 or HMAC-SHA-384 |
| every TLS 1.2 function | any HMAC | HMAC-SHA-256, HMAC-SHA-384 or HMAC-SHA-512 |

```rust
pub fn tls12_extended_master_secret<P: Tls12Prf<L>, const L: usize>(
    pre_master_secret: &[u8],
    session_hash: &[u8; L],
    master_secret_out: &mut [u8; MASTER_SECRET_LEN],
) -> Result<(), Error>;

pub fn tls12_key_expansion<P: Tls12Prf<L>, const L: usize>(
    master_secret: &[u8; MASTER_SECRET_LEN],
    server_random: &[u8; 32],
    client_random: &[u8; 32],
    key_block_out: &mut [u8],
) -> Result<(), Error>;
```

`Tls12Prf` and `Tls13Prf` are two traits of this crate, one per TLS version:

```rust
pub trait Tls12Prf<const L: usize>: PrfHmac<L> + sealed::Sealed {
    const SERVICE: Service;
}

pub trait Tls13Prf<const L: usize>: PrfHmac<L> + sealed::Sealed {
    const SERVICE: Service;
}
```

Each is implemented for the tested HMAC types only. `sealed::Sealed` is private to the crate, so code outside the crate cannot implement either trait. `SERVICE` is the service identifier of that version and hash. `oxicrypt-kdf` and its `PrfHmac` trait do not change.

The `_internal` forms exist for the power-up self-test and the ACVP harness. Each has the signature of its public form. They carry the same hash bound, skip the approved-service gate, and are not approved services; the guard they carry is described under **States**.

`crates/oxicrypt-tls-kdf/tests/internal_state_guard.rs` uses `tls12_key_expansion_internal` as its probe function.

TLS 1.3 labels are not restricted in code. Any label of 1 to 249 bytes is accepted, as now, because TLS 1.3 itself derives secrets under labels the application protocol chooses (key exporters, RFC 8446 §7.5). The restriction to TLS 1.3 use is stated in the Security Policy, as IG 2.4.B provides for a function an operator can call.

There is no function for the TLS 1.2 Finished value. SP 800-135 Rev. 1 §4.2.2 defines the TLS 1.2 KDF as the derivation of the master secret and of the keying material, and ACVP tests those two. A TLS library computes the Finished value with the module's HMAC service.

### Secrets

- The master secret is derived in a zeroizing buffer and copied to `master_secret_out` only on success. From then on the caller owns it: a later key expansion that fails does not erase it, and the caller zeroizes it when the session no longer needs it. In the `oxicrypt` crate it is a zeroizing type, `Tls12MasterSecret`.
- The key block is derived in a zeroizing buffer and copied to the caller only on success.

### Service identifiers in `oxicrypt-module`

`Tls12Kdf = 240` and `Tls13Kdf = 241` are retired and their numbers are not reused.

| Identifier | Value | Printed name |
|---|---|---|
| `Tls12KdfSha256` | 242 | `TLS 1.2 KDF (HMAC-SHA-256)` |
| `Tls12KdfSha384` | 243 | `TLS 1.2 KDF (HMAC-SHA-384)` |
| `Tls12KdfSha512` | 244 | `TLS 1.2 KDF (HMAC-SHA-512)` |
| `Tls13KdfSha256` | 245 | `TLS 1.3 KDF (HMAC-SHA-256)` |
| `Tls13KdfSha384` | 246 | `TLS 1.3 KDF (HMAC-SHA-384)` |

No profile's admitted set changes: the five are admitted under `Unrestricted` and refused under `Cnsa1`, `Cnsa2` and `Migration`, as the two are today.

### C interface

Six functions are added at ABI 4. `<hash>` is `sha256`, `sha384` or `sha512`.

```c
int oxi_tls12_extended_master_secret_<hash>(
    const uint8_t *pre_master_secret, size_t pre_master_secret_len,
    const uint8_t *session_hash,       /* H readable bytes */
    uint8_t *master_secret_out);       /* 48 writable bytes */

int oxi_tls12_key_expansion_<hash>(
    const uint8_t *master_secret,      /* 48 readable bytes */
    const uint8_t *server_random,      /* 32 readable bytes */
    const uint8_t *client_random,      /* 32 readable bytes */
    uint8_t *key_block_out, size_t key_block_len);
```

A pointer with no length parameter points to exactly the stated number of bytes; that is the caller's obligation and the header contract of each function states it. Each contract also states every result code the function returns, in order, and the service it is gated on.

No existing function, signature or buffer size changes. `OXI_ABI_VERSION` stays 4 and the library keeps its name. The export count goes from 337 to 343.

The header contracts of the four TLS 1.3 functions state every result code they return, `NullPointer = 10` included, and the service each is gated on.

### Rust interface of the `oxicrypt` crate

Ten safe methods are added to `Module`, one type, and four constants: `TLS12_MASTER_SECRET_LEN` (48), `TLS12_KEY_BLOCK_MAX_LEN` (256), `TLS13_SHA256_MAX_OKM_LEN` (8,160) and `TLS13_SHA384_MAX_OKM_LEN` (12,240). No other public item is added. The documentation of each method names the service it is gated on.

```rust
// <hash> is sha256, sha384 or sha512; H is 32, 48 or 64.
pub fn tls12_extended_master_secret_<hash>(self, pre_master_secret: &[u8], session_hash: &[u8; H])
    -> Result<Tls12MasterSecret, Error>;
pub fn tls12_key_expansion_<hash>(self, master_secret: &Tls12MasterSecret,
    server_random: &[u8; 32], client_random: &[u8; 32], len: usize) -> Result<Okm, Error>;

// <hash> is sha256 or sha384.
pub fn tls13_hkdf_expand_label_<hash>(self, secret: &[u8], label: &[u8], context: &[u8], len: usize)
    -> Result<Okm, Error>;
pub fn tls13_derive_secret_<hash>(self, secret: &[u8], label: &[u8], transcript_hash: &[u8], len: usize)
    -> Result<Okm, Error>;
```

`Tls12MasterSecret` holds its 48 bytes on the heap, as the crate's boxed key types do, so moving it moves a pointer and not the secret. `Okm` is the crate's existing zeroizing type for derived output.

### Power-up self-test

The TLS 1.2 self-test derives the extended master secret and then a 64-byte key block with HMAC-SHA-256, through the code the approved functions use, and compares both with the first case of the NIST ACVP sample vectors for `TLS-v1.2 / KDF / RFC7627` (group 1, case 1). The crate still exports two self-tests. A mismatch puts the module in its error state, as any self-test failure does.

### ACVP harness

The handler for `kdf-components / tls / 1.0`, its capability, its registration, its round-trip test and its vendored vector slice are removed. The `TLS-v1.2 / KDF / RFC7627` handler calls the two functions in turn. The `TLS-v1.3` handler is bound to the two tested hashes.

`docs/validation/` is a record of the sessions NIST's demonstration server graded. It is not edited: the session graded for `kdf-components / tls / 1.0` stays in it as history.

### Other places that name the changed items

The API manifest (`docs/llm-api-manifest/llm-api.yaml`) and its coverage script (`scripts/check-lama-coverage.ts`), `lama.yaml`, `README.md`, `crates/oxicrypt-tls-kdf/README.md`, `docs/api.md`, `docs/integration.md`, `docs/c-api-design.md`, `docs/design/rust-bindings.md`, `docs/cavp-mapping/` (`kdf.md` and `README.md`), `ROADMAP.md` where it states the export count, `vendor/nist/MANIFEST.toml`, `acvp-harness/src/dispatch.rs`, `acvp-harness/src/handlers/mod.rs` and `caps.rs`, `acvp-harness/tests/round_trip.rs`, `crates/oxicrypt-ffi/abi/v4.txt`, the generated header `crates/oxicrypt-ffi/include/oxicrypt.h`, the C integration tests and their `Makefile`, the declarations in `oxicrypt/src/sys.rs`, the re-exports in `oxicrypt/src/lib.rs`, the export count in `oxicrypt/src/sys_inventory.rs`, `oxicrypt/src/tests.rs` and `oxicrypt/tests/inventory.rs`, the tests in `oxicrypt/tests/`, `tools/doc-guard`, a new `scripts/gen-tls12-kdf-vectors.py`, `ISA.md` and `CHANGELOG.md`.

### Comments in touched files

Every comment this work adds or changes meets the repository's comment rules (`AGENTS.md`, **Comments** and the code-comments step of **Documentation sync**): each comment states what is, a comment that asserts a property is backed by a test or removed, and nothing describes what the code used to be.

## States

The functions keep no state of their own. The module is in one of five states, and the profile is fixed at initialisation.

| Module state | Profile | Public function | `_internal` function |
|---|---|---|---|
| `PowerOff` (before initialisation) | none yet | refuses, not operational | refuses, not operational |
| `SelfTest`, on the thread running the self-tests | any | refuses, not operational | runs |
| `SelfTest`, on any other thread | any | refuses, not operational | refuses, not operational |
| `Operational` | `Unrestricted` | runs | runs |
| `Operational` | `Cnsa1`, `Cnsa2`, `Migration` | refuses, algorithm restricted | runs |
| `Error` | any | refuses, not operational | refuses, not operational |
| `IntegrityUnverified` | any | refuses, not operational | refuses, not operational |
| leaves `Operational` during the derivation or before the output is copied | any | fails, not operational; outputs hold zeros | same |

`Error` and `IntegrityUnverified` are terminal for the process. Nothing is kept between calls or between processes. Network state, the clock and a caller abandoning a handshake do not affect these functions: each call is a function of its inputs and the module state.

## Failure paths

### The two TLS 1.2 functions of `oxicrypt-tls-kdf`

The first check that fails decides the result. Rows 1 to 4 write nothing to the output.

| # | Condition | Result |
|---|---|---|
| 1 | Module not operational | `Error::NotOperational { current }` |
| 2 | Profile does not admit the service | `Error::AlgorithmRestricted { service }` |
| 3 | `pre_master_secret` is empty (extended master secret) | `Error::InvalidInput` |
| 4 | `key_block_out` is empty or longer than 256 bytes (key expansion) | `Error::InvalidInput` |
| 5 | The module leaves `Operational` during the derivation or before the output is copied | `Error::NotOperational { current }`; the output (`master_secret_out` or `key_block_out`) holds zeros for its full length |

The lengths of the session hash, the master secret and the randoms are fixed by their types. No input makes a TLS 1.2 function panic.

### The six C functions

The first check that fails decides the result. Rows 1 to 6 leave the output buffer untouched.

| # | Condition | Result |
|---|---|---|
| 1 | Each pointer, in parameter order: a fixed-size pointer is NULL, or `pre_master_secret` or `key_block_out` is NULL with a non-zero length, giving `NullPointer = 10`; or its range runs past the top of the address space or its length exceeds `isize::MAX`, giving `InvalidInput = 5` | as stated |
| 2 | The output shares a byte with an input | `InvalidInput = 5` |
| 3 | Module not operational | `NotOperational = 1` |
| 4 | Profile does not admit the service | `AlgorithmRestricted = 6` |
| 5 | `pre_master_secret_len` is 0 | `InvalidInput = 5` |
| 6 | `key_block_len` is 0 or above 256 | `InvalidInput = 5` |
| 7 | The module leaves `Operational` during the derivation or before the output is copied | `NotOperational = 1`; the output holds zeros for its full length |

A NULL `pre_master_secret` or `key_block_out` with length 0 passes row 1 and is refused by row 5 or 6.

Rows 1 to 4 are the checks, in the order, that the library's SLH-DSA key generation functions make. Rows 3 to 6 are all decided before any derivation starts and before any output is staged, which is why they leave the output untouched; the TLS 1.3 functions make their state and input checks after staging and so zeroize `out` on those refusals. Each header contract states its own function's behaviour.

### The ten methods of the `oxicrypt` crate

| Condition | Result |
|---|---|
| TLS 1.2 key expansion, `len` above 256; TLS 1.3, `len` above 255 × `H` | `Error::OutputTooLong`, before anything is allocated or called |
| TLS 1.2 key expansion, `len` is 0 | `Error::InvalidInput`, from the library |
| TLS 1.3, `len` is 0 | an empty output, as the C function returns |
| Any other refusal by the library | the crate's `Error` for the code: `NotOperational`, `AlgorithmRestricted`, `InvalidInput` |

Fixed-size inputs are arrays, so their lengths cannot be wrong. On any error no secret type is returned.

The behaviour of the four TLS 1.3 C functions does not change.

## Numbers

| Number | Value | Derivation |
|---|---|---|
| Master secret | 48 bytes | RFC 5246 §8.1: "The master secret is always exactly 48 bytes in length." RFC 7627 §4 takes bytes 0 to 47. |
| Each random | 32 bytes | RFC 5246 §7.4.1.2: `Random` is a 4-byte time and 28 random bytes. |
| Session hash | `H` bytes | RFC 7627 §3: `session_hash = Hash(handshake_messages)`, and for TLS 1.2 the hash "is the one defined in Section 7.4.9 of [RFC5246] for the Finished message computation", which is the hash of the PRF. |
| Pre-master secret, minimum | 1 byte | An empty secret is not the output of any key exchange. RFC 5246 §8.1.2 strips leading zero bytes from a Diffie-Hellman result, so no larger minimum can be assumed. A minimum strength for HMAC keys is a module-wide question outside this document. |
| Pre-master secret, maximum | none in Rust; `isize::MAX` bytes in C | HMAC accepts a key of any length (FIPS 198-1 §4). The C limit is the largest range one object can span. |
| Key block | 1 to 256 bytes | RFC 5246 §6.3: the suite "which requires the most material ... requires 2 x 32 byte keys and 2 x 32 byte MAC keys, for a total 128 bytes". 256 is twice that, which leaves room for suites with 48-byte MAC keys defined since. ACVP tests 64 to 128 bytes (512 to 1024 bits); the acceptance tests cover the rest of the range against an independent computation. |
| Hashes, TLS 1.2 | SHA-256, SHA-384, SHA-512 | SP 800-135 Rev. 1 §4.2.2 condition (3); the ACVP `TLS-v1.2` specification lists `SHA2-256`, `SHA2-384`, `SHA2-512`. |
| Hashes, TLS 1.3 | SHA-256, SHA-384 | The ACVP `TLS-v1.3` specification lists `SHA2-256` and `SHA2-384`; RFC 8446 §B.4 defines no cipher suite over another hash. |
| TLS 1.3 output, `oxicrypt` crate | at most 255 × `H` bytes | RFC 5869 §2.3: HKDF-Expand produces at most 255 blocks. |
| TLS 1.3 label | 1 to 249 bytes | Unchanged. RFC 8446 §7.1: the label field is at most 255 bytes including the 6-byte prefix `"tls13 "`. |
| Exported C functions | 343 | 337 + 6. |
| Service identifiers | 265 | 262 − 2 + 5. |
| Self-test work | 8 HMAC-SHA-256 computations, up from 4 | P_hash (RFC 5246 §5) costs two HMACs per 32-byte block: 48 bytes is two blocks, 64 bytes is two blocks. |

## Platform behaviour relied on

| Behaviour | Confirmed by |
|---|---|
| ACVP `TLS-v1.2 / KDF / RFC7627` offers `hashAlg` SHA2-256, SHA2-384, SHA2-512 and `keyBlockLength` 512 to 1024 bits | the ACVP KDF TLS specification, §7.2 and §7.2.1 |
| ACVP `TLS-v1.3 / KDF / RFC8446` offers `hmacAlg` SHA2-256 and SHA2-384 | the ACVP TLS 1.3 KDF specification |
| The NIST sample vectors use a 48-byte pre-master secret, 32-byte randoms, a session hash of `H` bytes, and 64 or 128 byte key blocks | the 18 cases of `vendor/nist/acvp-server/gen-val/json-files/TLS-v1.2-KDF-RFC7627/kat-slice.json` |
| The RFC 7627 master secret formula and the RFC 5246 §6.3 key block formula, with the randoms in the order server then client, reproduce all 18 NIST answers | `scripts/gen-tls12-kdf-vectors.py`, which computes them with a standard-library HMAC and refuses to write its vectors unless all 18 match |
| A trait with a private supertrait cannot be implemented outside the module that defines it | Rust's privacy rules: the implementation must also implement the supertrait, which it cannot name (compiler error `E0277`); the crate's `compile_fail` tests keep it so |
| A function appended to `abi/v4.txt` does not change the ABI number; an edited or removed line does | the rule stated in that file and enforced by `abi_tests.rs` |
| The C header is generated from the Rust source | `cbindgen` in the crate's build script |
| `docs/validation/` is derived from graded session rows and is a record of gradings | `scripts/check-acvp-evidence.py` and `scripts/gen-acvp-evidence-md.py` |

## Security Policy

The policy is kept outside this repository and changes in step:

- One approved-service row per identifier, naming the Rust and C entry points.
- The statement IG D.Q requires: the module supports the RFC 7627 form of the TLS 1.2 KDF and not the RFC 5246 form.
- The restriction IG 2.4.B and SP 800-135 Rev. 1 §4.2.2 condition (1) require: the TLS 1.2 functions are used only within the TLS 1.2 protocol, and the TLS 1.3 functions only within the TLS 1.3 protocol.
- Rows in the sensitive security parameter table for the pre-master secret, the master secret, the key block and the TLS 1.3 secrets.
- The C interface table gains the TLS 1.2 functions; the crate inventory names the functions as built; the self-test table names the new vector; the vendor-testing section drops the `kdf-components / tls` paragraph; the exported function count reads 343.

## Compatibility

- **Breaking for Rust callers of `oxicrypt-tls-kdf`:** `tls12_master_secret`, `tls12_prf` and their `_internal` forms are gone; `tls12_extended_master_secret` no longer fills a key block and takes the session hash as an array; every function refuses, at compile time, an HMAC outside the tested set. In this repository the callers are the ACVP harness and the crate's own `tests/internal_state_guard.rs`, both changed by this work.
- **Breaking for Rust code that names `Service::Tls12Kdf` or `Service::Tls13Kdf`.**
- **C callers are unaffected:** additions only.

## Out of scope

- A TLS 1.2 Finished function, and key exporters for TLS 1.2 (RFC 5705).
- TLS 1.0 and 1.1.
- A fixed list of TLS 1.3 labels.
- A C function that reports which service a profile refused.
- Admitting any TLS service under a CNSA profile.
- A minimum length for HMAC keys, PBKDF2 parameter minimums, and anything else in `oxicrypt-kdf` or `oxicrypt-hmac`.
- Requiring the operational state at the `_internal` functions (issue #315).
- Safe methods in the `oxicrypt` crate for exported functions this work does not add or change (`ROADMAP.md`).
- Any change to the single approved mode of operation.
