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
- **Span check, disjointness, refusal, zeroize, staging, Rust counterpart.** As defined in `prd/key-derivation-approved-services.md`. "Untouched" means an output is as the caller passed it; "zeroized" that it holds zeros for its full length.

## Review scope

- `crates/oxicrypt-tls-kdf`
- `crates/oxicrypt-ffi/src/tls12.rs`
- `crates/oxicrypt-ffi/src/lib.rs`: `oxi_tls1*`
- `crates/oxicrypt-ffi/include/oxicrypt.h`: `oxi_tls1*`
- `oxicrypt/src/ops.rs`: `tls1*`

## Standards

| Design call | Document and clause | Verbatim quote | What it decides |
|---|---|---|---|
| A refusal writes nothing to the output | `ISO.IEC.19790-2012` 7.3.3 e) | "All output signals, indicators (e.g. error indicator), and status data (including return codes … used to indicate the status of a cryptographic module shall [03.11] exit via the "status output" interface." | A refusal is status, so it leaves by the return code alone. The TLS 1.3 functions in Rust and C leave the output untouched on every refusal, as the TLS 1.2 functions already do. |
| A failure after the derivation zeroizes the output | `ISO.IEC.19790-2012` 7.3.3 b) | "All data output via the “data output” interface shall [03.07] be inhibited while performing manual entry, pre-operational self-tests, software/firmware loading and zeroisation; or when the cryptographic module is in an error state." | Only a PRF failure or a failed state re-check writes to the output on an error, and it zeroizes it. |
| The state and profile checks come before any work | `ISO.IEC.19790-2012` 7.10.1 | "The cryptographic module shall not [10.09] perform any cryptographic operations or output control and data via the control and data output interface while in an error state." | The four `oxi_tls13_*` functions call `admit` before they stage, and make every check before they allocate. A refused request allocates nothing. |
| Range and overlap refusal in the C functions | `ISO.IEC.19790-2012` 7.3.3 a) and b) | "All data (except control data entered via the control input interface) that is input to and processed by a cryptographic module … shall [03.05] enter via the "data input" interface. … All data (except status data output via the status output interface and control data output via the control output interface) that is output from a cryptographic module … shall [03.06] exit via the "data output" interface." | Input and output are separate interfaces. The documents say nothing more specific about caller memory; the strongest choice consistent across the C library is the check the six TLS 1.2 functions already make, so the four `oxi_tls13_*` functions make it too. |
| TLS 1.3 secret at least `L` bytes | `RFC.5869` 2.3 | "PRK      a pseudorandom key of at least HashLen octets" | The key HKDF-Expand takes is at least `L` bytes. The four TLS 1.3 functions, at every layer, refuse a `secret` shorter than `L` (32 or 48 bytes), the empty secret included. |
| The TLS 1.3 secret is that key | `RFC.8446` 7.1 | "HKDF-Expand(Secret, HkdfLabel, Length)" | HKDF-Expand-Label passes its `Secret` to HKDF-Expand as the PRK, so the RFC 5869 minimum applies to it. |
| Derive-Secret lengths | `RFC.8446` 7.1 | "Derive-Secret(Secret, Label, Messages) = HKDF-Expand-Label(Secret, Label, Transcript-Hash(Messages), Hash.length)" | The output of Derive-Secret is `Hash.length` bytes and its context is a transcript hash of `Hash.length` bytes. `tls13_derive_secret` at every layer refuses an output or a transcript hash of any other length with `InvalidInput`. HKDF-Expand-Label keeps its range, because key and IV lengths differ. |
| An empty output is refused | `NIST.SP.800-56Cr2` 5.1 | "L – A positive integer that indicates the length (in bits) of the secret keying material to be derived using the auxiliary PRF-based KDF during the execution of the key-expansion step" | The TLS 1.3 functions at every layer refuse an empty output with `InvalidInput`, as TLS 1.2 key expansion already does. |
| An over-long output is its own error | `NIST.SP.800-56Cr2` 5.1 | "An error event will occur during the execution of the KDF if L is too large." | Too long an output has its own result, `KdfError::OutputTooLong` in Rust and `OutputTooLong = 12` in C, for HKDF-Expand-Label and TLS 1.2 key expansion at every layer, as for the other KDF functions. |
| HKDF-Expand output bound | `RFC.5869` 2.3 | "L        length of output keying material in octets (<= 255*HashLen)" | HKDF-Expand-Label refuses more than 255 × `L` bytes with `OutputTooLong`. |
| TLS 1.2 pre-master secret minimum | `NIST.SP.800-131Ar2` 10, Table 9 | "Keys less than 112 bits in length are disallowed for HMAC generation." | The pre-master secret keys the TLS 1.2 PRF, which is HMAC. `tls12_extended_master_secret` at every layer refuses one shorter than 14 bytes with `InvalidInput`. |
| A success is only an approved service's | `NIST.FIPS-140-3-IG` 2.4.C, Additional Comment 3 | "The service indicator shall be consistent with the approved implementation of security algorithms with FIPS 140-3 requirements met" | The success of a TLS `_internal` function is not the approved indicator, and the Security Policy's indicator statement excludes the four by name. |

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
6. **A caller of any TLS key derivation function, in Rust, C or the `oxicrypt` crate,** meets the rules of the other KDF functions: a secret below its minimum and an empty output are refused, an over-long output is reported as too long, a C pointer range that cannot be addressed or that overlaps another is refused, and every refusal leaves the output as passed.

## Interfaces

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
) -> Result<(), KdfError>;

pub fn tls12_key_expansion<P: Tls12Prf<L>, const L: usize>(
    master_secret: &[u8; MASTER_SECRET_LEN],
    server_random: &[u8; 32],
    client_random: &[u8; 32],
    key_block_out: &mut [u8],
) -> Result<(), KdfError>;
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

### Error type and the HKDF-Expand loop

The eight derivation functions, `tls12_extended_master_secret`, `tls12_key_expansion`, `tls13_hkdf_expand_label`, `tls13_derive_secret` and their `_internal` forms, return `Result<(), oxicrypt_kdf::KdfError>`: a module error arrives as `KdfError::Module(e)`, an over-long output as `KdfError::OutputTooLong`. `self_test` and `tls13_self_test` keep `Result<(), SelfTestFailure>`.

The HKDF-Expand loop of `tls13_hkdf_expand_label_no_zeroize` is replaced by one call, `oxicrypt_kdf::hkdf_expand_internal::<P, L>(secret, info, out)`, whose `KdfError` is returned unchanged (`prd/key-derivation-approved-services.md` specifies that function). Every successful output of `tls13_hkdf_expand_label`, `tls13_derive_secret` and their `_internal` forms is unchanged, and `tls13_hkdf_expand_label_checked` keeps its re-check and zeroization.

### Changes that bring the existing functions into line

Each list gives the full refusal order. No signature of a C function changes, no successful output changes, and `OXI_ABI_VERSION` stays 4.

**`oxicrypt-tls-kdf`.**

- `tls13_hkdf_expand_label`: 1 not operational, `Module(NotOperational)`; 2 profile, `Module(AlgorithmRestricted)` carrying `P::SERVICE`; 3 `secret` shorter than `L` bytes, the empty secret included, `Module(InvalidInput)` (new); 4 `label` empty or longer than 249 bytes, or `context` longer than 255, `Module(InvalidInput)`; 5 `out` empty, `Module(InvalidInput)` (new; today `Ok(())`); 6 `out` longer than 255 × `L`, `OutputTooLong` (new; today `InvalidInput`); 7 a PRF failure, its error; 8 the re-check, `require_operational_for_output`, fails, `Module(NotOperational)`. Rows 1 to 6 leave `out` untouched (new for rows 3 to 6, which today zeroize it); rows 7 and 8 zeroize it. Rows 3 to 6 run in the gated function before the body is called; the body keeps only the derivation, the re-check and the zeroization. The `u16` length check stays after row 6, where neither hash can reach it (255 × 48 = 12,240).
- `tls13_derive_secret`: rows 1 to 3 as above; 4 `label` empty or longer than 249 bytes, or the transcript hash not exactly `L` bytes, `Module(InvalidInput)` (new for the transcript hash); 5 `out` not exactly `L` bytes, empty and over-long included, `Module(InvalidInput)` (new); rows 7 and 8 as above. Rows 1 to 5 leave `out` untouched.
- `tls13_hkdf_expand_label_internal` and `tls13_derive_secret_internal`: row 1 is `require_self_test_started`, there is no row 2, the other refusal rows are their public form's, and row 8 uses `require_self_test_started`. Every refusal leaves `out` untouched.
- `tls12_key_expansion` and `tls12_key_expansion_internal`: 1 the state (`require_operational`, or `require_self_test_started` for `_internal`); 2 profile, public form only; 3 `key_block_out` empty, `Module(InvalidInput)`; 4 longer than 256 bytes, `OutputTooLong` (new; today `InvalidInput`, and checked before the empty case); 5 a PRF failure or a failed re-check, `key_block_out` zeroized. Rows 1 to 4 leave it untouched, as today.
- `tls12_extended_master_secret` and its `_internal` form: a `pre_master_secret` shorter than 14 bytes, the empty one included, is refused with `Module(InvalidInput)` where today only the empty one is, in the same position, leaving `master_secret_out` untouched. Every other code and its order is unchanged. The independent vectors of `scripts/gen-tls12-kdf-vectors.py` gain a 14-byte pre-master secret for each hash and keep their other twelve: the tests that read them in this crate, the C library and the `oxicrypt` crate compare the 14-byte vectors, and test the 1-byte ones as a refused extended master secret and as key expansion from their master secrets.

**C library.** Every function below makes, in this order: the span check of each pointer in parameter order, the output included; disjointness of the output from each input; `admit`, giving `NotOperational = 1` or `AlgorithmRestricted = 6`; its input checks; its output-length check; and only then stages. Every refusal leaves the output untouched and allocates nothing.

- `oxi_tls13_hkdf_expand_label_sha256`, `oxi_tls13_hkdf_expand_label_sha384`: spans of the secret, label, context and `out` (new for the address-overflow case and for `out`); disjointness of `out` from each input, `InvalidInput = 5` (new); `admit`, now before staging; `secret_len` below `H`, `InvalidInput = 5` (new); the label and context checks, `InvalidInput = 5`; `out_len` 0, `InvalidInput = 5` (new; today `0`); `out_len` above 255 × `H`, `OutputTooLong = 12` (new; today `InvalidInput = 5`, or `NotOperational = 1` when the module is not operational); then `staged_output` with a cap of 255 × `H` + 1.
- `oxi_tls13_derive_secret_sha256`, `oxi_tls13_derive_secret_sha384`: as the two above, except that `transcript_hash_len` other than `H` returns `InvalidInput = 5` with the label check, and `out_len` other than `H` returns `InvalidInput = 5` in place of the empty and over-long checks; staging is then of exactly `H` bytes.
- For all four, codes 6 and 5, and code 1 returned before the derivation, no longer zeroize `out`: today the gate and the input checks run inside `staged_output`'s fill, which zeroizes on their codes. Today `staged_output` allocates before the gate; after this change no refused request allocates.
- `oxi_tls12_key_expansion_sha256`, `_sha384`, `_sha512`: `key_block_len` above 256 returns `OutputTooLong = 12` (new; today `InvalidInput = 5`), after the empty check, which keeps `InvalidInput = 5`.
- `oxi_tls12_extended_master_secret_sha256`, `_sha384`, `_sha512`: `pre_master_secret_len` below 14 returns `InvalidInput = 5` (new below 14; today only 0), output untouched.
- The header contract of each of these ten functions lists every code in this order and states that every refusal leaves the output untouched.

**`oxicrypt` crate.** Each method inherits the codes of the C function it calls, mapped as today. The four TLS 1.3 methods return `Error::InvalidInput` for a `secret` shorter than `H` and for a `len` of 0, and their rustdoc sentence "A `len` of 0 returns an empty output" goes. `tls12_extended_master_secret_*` return `Error::InvalidInput` for a pre-master secret under 14 bytes. The TLS 1.2 key expansion and HKDF-Expand-Label methods keep the length check they make before calling, `Error::OutputTooLong` above their maximum. `tls13_derive_secret_sha256` and `tls13_derive_secret_sha384` replace theirs with one check, made before allocating anything: a `len` or a transcript hash other than `H` is `Error::InvalidInput`, a `len` above 255 × `H` included.

## States and transitions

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

Per function, with the position of each refusal and what it leaves in the output:

| Function | `PowerOff`, `Error`, `IntegrityUnverified`, or `SelfTest` off the self-test thread | `Operational`, profile refuses | Leaves `Operational` during the derivation or before release |
|---|---|---|---|
| `tls13_hkdf_expand_label`, `tls13_derive_secret` | `KdfError::Module(NotOperational)`, first; untouched | `KdfError::Module(AlgorithmRestricted)`, second; untouched | `KdfError::Module(NotOperational)`; zeroized |
| their `_internal` forms | `KdfError::Module(NotOperational)`, first; untouched | runs | the same, through `require_self_test_started`; zeroized |
| `tls12_key_expansion`, `tls12_extended_master_secret` | `KdfError::Module(NotOperational)`, first; untouched | `KdfError::Module(AlgorithmRestricted)`, second; untouched | `KdfError::Module(NotOperational)`; zeroized |
| the four `oxi_tls13_*` | `NotOperational = 1`, after the span and disjointness checks and before any allocation; untouched | `AlgorithmRestricted = 6`, next; untouched | `NotOperational = 1`; zeroized |
| the six `oxi_tls12_*` | `NotOperational = 1`, after the span and disjointness checks, as today; untouched | `AlgorithmRestricted = 6`, next; untouched | `NotOperational = 1`; zeroized |

`Error` and `IntegrityUnverified` are terminal for the process. Nothing is kept between calls or between processes. Network state, the clock and a caller abandoning a handshake do not affect these functions: each call is a function of its inputs and the module state.

## Failure paths

### The two TLS 1.2 functions of `oxicrypt-tls-kdf`

The first check that fails decides the result. Rows 1 to 4 write nothing to the output.

| # | Condition | Result |
|---|---|---|
| 1 | Module not operational | `KdfError::Module(Error::NotOperational { current })` |
| 2 | Profile does not admit the service | `KdfError::Module(Error::AlgorithmRestricted { service })` |
| 3 | `pre_master_secret` shorter than 14 bytes, empty included (extended master secret) | `KdfError::Module(Error::InvalidInput)` |
| 4 | `key_block_out` is empty (key expansion) | `KdfError::Module(Error::InvalidInput)` |
| 4a | `key_block_out` longer than 256 bytes (key expansion) | `KdfError::OutputTooLong` |
| 5 | The PRF fails, or the module leaves `Operational` during the derivation or before the output is copied | its error, or `KdfError::Module(Error::NotOperational { current })`; the output (`master_secret_out` or `key_block_out`) holds zeros for its full length |

Rows 4 and 4a also hold, with rows 1 and 5 through `require_self_test_started` and no row 2, for the `_internal` forms. The lengths of the session hash, the master secret and the randoms are fixed by their types. No input makes a TLS 1.2 function panic.

### The four TLS 1.3 functions of `oxicrypt-tls-kdf`

`tls13_hkdf_expand_label` and `tls13_derive_secret`; the `_internal` forms skip row 2 and use `require_self_test_started` for rows 1 and 8:

| # | Condition | Result |
|---|---|---|
| 1 | Module not operational | `KdfError::Module(Error::NotOperational { current })`; `out` untouched |
| 2 | Profile does not admit `P::SERVICE` | `KdfError::Module(Error::AlgorithmRestricted { service })`; `out` untouched |
| 3 | `secret` shorter than `L` bytes, empty included | `KdfError::Module(Error::InvalidInput)`; `out` untouched |
| 4 | `label` empty or longer than 249 bytes, or the context longer than 255; for `tls13_derive_secret`, the transcript hash not exactly `L` bytes | `KdfError::Module(Error::InvalidInput)`; `out` untouched |
| 5 | `out` empty; for `tls13_derive_secret`, `out` not exactly `L` bytes, and row 6 does not apply | `KdfError::Module(Error::InvalidInput)`; `out` untouched |
| 6 | `tls13_hkdf_expand_label`: `out` longer than 255 × `L` bytes | `KdfError::OutputTooLong`; `out` untouched |
| 7 | The PRF fails | its error; `out` zeroized |
| 8 | The state re-check fails | `KdfError::Module(Error::NotOperational { current })`; `out` zeroized |

Every error reuses an existing variant of `KdfError`. No input makes a TLS 1.3 function panic.

### The six C functions

The first check that fails decides the result. Rows 1 to 6 leave the output buffer untouched.

| # | Condition | Result |
|---|---|---|
| 1 | Each pointer, in parameter order: a fixed-size pointer is NULL, or `pre_master_secret` or `key_block_out` is NULL with a non-zero length, giving `NullPointer = 10`; or its range runs past the top of the address space or its length exceeds `isize::MAX`, giving `InvalidInput = 5` | as stated |
| 2 | The output shares a byte with an input | `InvalidInput = 5` |
| 3 | Module not operational | `NotOperational = 1` |
| 4 | Profile does not admit the service | `AlgorithmRestricted = 6` |
| 5 | `pre_master_secret_len` below 14 | `InvalidInput = 5` |
| 6 | `key_block_len` is 0 | `InvalidInput = 5` |
| 6a | `key_block_len` above 256 | `OutputTooLong = 12` |
| 7 | The module leaves `Operational` during the derivation or before the output is copied | `NotOperational = 1`; the output holds zeros for its full length |

A NULL `pre_master_secret` or `key_block_out` with length 0 passes row 1 and is refused by row 5 or 6.

Rows 1 to 4 are the checks, in the order, that the library's SLH-DSA key generation functions make. Rows 3 to 6a are all decided before any derivation starts and before any output is staged, which is why they leave the output untouched. Each header contract states its own function's behaviour.

### The four TLS 1.3 C functions

| # | Condition | Result |
|---|---|---|
| 1 | Span of each pointer, in parameter order, `out` included | `NullPointer = 10` or `InvalidInput = 5` |
| 2 | `out` shares a byte with the secret, the label or the context | `InvalidInput = 5` |
| 3 | Module not operational | `NotOperational = 1` |
| 4 | Profile does not admit the service | `AlgorithmRestricted = 6` |
| 5 | `secret_len` below `H` | `InvalidInput = 5` |
| 6 | The label empty or longer than 249 bytes, or the context longer than 255; for Derive-Secret, `transcript_hash_len` other than `H` | `InvalidInput = 5` |
| 7 | `out_len` is 0; for Derive-Secret, `out_len` other than `H`, and row 8 does not apply | `InvalidInput = 5` |
| 8 | HKDF-Expand-Label: `out_len` above 255 × `H` | `OutputTooLong = 12` |
| 9 | The derivation fails, or the module leaves `Operational` before the copy | `NotOperational = 1`; `out` zeroized |

Rows 1 to 8 leave `out` untouched and allocate nothing. Today codes 1, 6 and the label and context 5 zeroize `out`, a refusal allocates a staging buffer, an `out_len` of 0 returns `0`, an `out_len` above 255 × `H` returns `InvalidInput = 5` when the module is operational and `NotOperational = 1` when it is not, and the address-overflow case, the span of `out` and row 2 are not checked.

### The ten methods of the `oxicrypt` crate

| Condition | Result |
|---|---|
| TLS 1.2 key expansion, `len` above 256; HKDF-Expand-Label, `len` above 255 × `H` | `Error::OutputTooLong`, before anything is allocated or called |
| Derive-Secret, `len` or `transcript_hash` other than `H` bytes | `Error::InvalidInput`, before anything is allocated or called |
| TLS 1.2 key expansion or TLS 1.3, `len` is 0; TLS 1.3, `secret` shorter than `H`; extended master secret, `pre_master_secret` shorter than 14 bytes | `Error::InvalidInput`, from the library's code 5 |
| Any other refusal by the library | the crate's `Error` for the code: `NotOperational`, `AlgorithmRestricted`, `InvalidInput`, `OutputTooLong` |

Fixed-size inputs are arrays, so their lengths cannot be wrong. On any error no secret type is returned.

## Numbers

| Number | Value | Derivation |
|---|---|---|
| Master secret | 48 bytes | RFC 5246 §8.1: "The master secret is always exactly 48 bytes in length." RFC 7627 §4 takes bytes 0 to 47. |
| Each random | 32 bytes | RFC 5246 §7.4.1.2: `Random` is a 4-byte time and 28 random bytes. |
| Session hash | `H` bytes | RFC 7627 §3: `session_hash = Hash(handshake_messages)`, and for TLS 1.2 the hash "is the one defined in Section 7.4.9 of [RFC5246] for the Finished message computation", which is the hash of the PRF. |
| Pre-master secret, minimum | 14 bytes, in every interface | SP 800-131A Rev. 2 Table 9: HMAC keys under 112 bits are disallowed, and the pre-master secret is the PRF's HMAC key. RFC 5246 §8.1.2 strips leading zero bytes from a Diffie-Hellman result; a group of at least 2048 bits leaves more than 14 bytes except with negligible probability. RSA pre-master secrets are 48 bytes, and every vendored ACVP case uses 48 (Open risks, R2). |
| TLS 1.3 secret | at least `L` bytes: 32 for SHA-256, 48 for SHA-384, in every interface | RFC 5869 §2.3: the PRK is "at least HashLen octets"; RFC 8446 §7.1 passes `Secret` to HKDF-Expand as the PRK. |
| HKDF-Expand-Label output | 1 to 255 × `L` bytes: 8,160 for SHA-256, 12,240 for SHA-384, in every interface | RFC 5869 §2.3 for the maximum, refused with `OutputTooLong`; SP 800-56C Rev. 2 §5.1 for the minimum. The C staging cap is 255 × `H` + 1. |
| Derive-Secret output and transcript hash | exactly `L` bytes: 32 for SHA-256, 48 for SHA-384, in every interface | RFC 8446 §7.1: Derive-Secret expands to `Hash.length` over `Transcript-Hash(Messages)`, a hash output. |
| C functions whose refusals change | 10 | 4 TLS 1.3, 3 TLS 1.2 key expansion, 3 TLS 1.2 extended master secret. |
| Pre-master secret, maximum | none in Rust; `isize::MAX` bytes in C | HMAC accepts a key of any length (FIPS 198-1 §4). The C limit is the largest range one object can span. |
| Key block | 1 to 256 bytes; 256 is the module's limit | No standard sets a maximum: the RFC 5246 §5 PRF "produces an output of arbitrary length", and SP 800-135 Rev. 1 §4.2.2 sets no length condition. The module limits the key block to 256 bytes, twice the 128 bytes of RFC 5246 §6.3 for the suite "which requires the most material ... requires 2 x 32 byte keys and 2 x 32 byte MAC keys, for a total 128 bytes", which leaves room for suites with 48-byte MAC keys defined since. ACVP tests 64 to 128 bytes (512 to 1024 bits); the acceptance tests cover the rest of the range against an independent computation. |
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
| `slice_from_raw` in `crates/oxicrypt-ffi/src/lib.rs`, which the four TLS 1.3 functions use today, refuses NULL with a length and a length above `isize::MAX` only, and `out` gets a NULL check only; `span` in `src/aes.rs` also refuses a range past the top of the address space | the two functions, read |
| `staged_output` allocates `min(len, cap)` bytes before it calls its fill, and zeroizes the output on any non-zero code from the fill when `len < cap`, so a check made inside the fill allocates and zeroizes | `staged_output` in `src/lib.rs`, read |
| The ACVP TLS 1.3 handler passes Derive-Secret a secret, transcript hash and output of exactly `L` bytes | the 30 vendored cases and `acvp-harness/src/handlers/tls13_kdf.rs`, read (Open risks, R1) |

## Parity with the existing surface

Read against the surface as built before **Changes that bring the existing functions into line**. The 18 check columns are those of the parity table of `prd/key-derivation-approved-services.md`; column 5 includes the Derive-Secret lengths and column 6 the TLS 1.2 pre-master secret minimum.

| Function | 1 Span | 2 Disjoint | 3 Gate order | 4 Gate first | 5 Bounds | 6 Secret min | 7 Empty out | 8 Max first | 9 Too-long code | 10 Refusal untouched | 11 Staging | 12 Re-check | 13 Zeroize on failure | 14 Intermediates | 15 No secret by value | 16 Error order | 17 Rust counterpart | 18 Approved indicator | Disposition |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `tls12_extended_master_secret` | n/a | n/a | Y | Y | n/a | N | n/a | n/a | n/a | Y | n/a | Y | Y | Y | Y | Y | n/a | Y | in scope: ISC-367 |
| `tls12_key_expansion` | n/a | n/a | Y | Y | n/a | n/a | Y | Y | N | Y | n/a | Y | Y | Y | Y | Y | n/a | Y | in scope: ISC-363 |
| `tls12_extended_master_secret_internal`, `tls12_key_expansion_internal` | n/a | n/a | N | Y | n/a | N | Y | Y | N | Y | n/a | Y | Y | Y | Y | Y | n/a | N | out of scope: the profile check (column 3) and the indicator (column 18), by ruling; columns 6 and 9 are in scope under ISC-367 and ISC-363 |
| `tls13_hkdf_expand_label` | n/a | n/a | Y | Y | n/a | N | N | Y | N | N | n/a | Y | Y | Y | Y | Y | n/a | Y | in scope: ISC-361, ISC-362 |
| `tls13_derive_secret` | n/a | n/a | Y | Y | N | N | N | Y | N | N | n/a | Y | Y | Y | Y | Y | n/a | Y | in scope: ISC-361, ISC-362, ISC-366 |
| `tls13_hkdf_expand_label_internal`, `tls13_derive_secret_internal` | n/a | n/a | N | Y | N | N | N | Y | N | N | n/a | Y | Y | Y | Y | Y | n/a | N | out of scope: the profile check (column 3) and the indicator (column 18), by ruling; columns 5 (Derive-Secret only), 6, 7, 9 and 10 are in scope under ISC-361, ISC-362 and ISC-366 |
| `self_test`, `tls13_self_test`, `MASTER_SECRET_LEN`, `Tls12Prf`, `Tls13Prf` | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | Y | Y | n/a | n/a | consistent: self-tests, a constant and sealed traits |
| `oxi_tls12_extended_master_secret_sha256`, `oxi_tls12_extended_master_secret_sha384`, `oxi_tls12_extended_master_secret_sha512` | Y | Y | Y | Y | n/a | N | n/a | n/a | n/a | Y | Y | Y | Y | Y | n/a | Y | Y | Y | in scope: ISC-367 |
| `oxi_tls12_key_expansion_sha256`, `oxi_tls12_key_expansion_sha384`, `oxi_tls12_key_expansion_sha512` | Y | Y | Y | Y | n/a | n/a | Y | Y | N | Y | Y | Y | Y | Y | n/a | Y | Y | Y | in scope: ISC-363 |
| `oxi_tls13_hkdf_expand_label_sha256`, `oxi_tls13_hkdf_expand_label_sha384` | N | N | Y | N | n/a | N | N | N | N | N | Y | Y | Y | Y | n/a | Y | Y | Y | in scope: ISC-360, ISC-362 |
| `oxi_tls13_derive_secret_sha256`, `oxi_tls13_derive_secret_sha384` | N | N | Y | N | N | N | N | N | N | N | Y | Y | Y | Y | n/a | Y | Y | Y | in scope: ISC-360, ISC-362, ISC-366 |
| `Module::tls12_extended_master_secret_sha256`, `Module::tls12_extended_master_secret_sha384`, `Module::tls12_extended_master_secret_sha512` | n/a | n/a | Y | Y | n/a | N | n/a | n/a | n/a | n/a | n/a | Y | Y | Y | Y | Y | n/a | Y | in scope: ISC-367 |
| `Module::tls12_key_expansion_sha256`, `Module::tls12_key_expansion_sha384`, `Module::tls12_key_expansion_sha512` | n/a | n/a | Y | Y | n/a | n/a | Y | Y | Y | n/a | n/a | Y | Y | Y | Y | Y | n/a | Y | consistent |
| `Module::tls13_hkdf_expand_label_sha256`, `Module::tls13_hkdf_expand_label_sha384` | n/a | n/a | Y | Y | n/a | N | N | Y | Y | n/a | n/a | Y | Y | Y | Y | Y | n/a | Y | in scope: ISC-362 |
| `Module::tls13_derive_secret_sha256`, `Module::tls13_derive_secret_sha384` | n/a | n/a | Y | Y | N | N | N | Y | Y | n/a | n/a | Y | Y | Y | Y | Y | n/a | Y | in scope: ISC-362, ISC-366 |

## Security Policy

The policy is kept outside this repository and changes in step. Each statement names the IG clause it answers.

- IG 2.4.C and C.B: one approved-service row per identifier, naming the Rust and C entry points.
- IG D.Q: the module supports the RFC 7627 form of the TLS 1.2 KDF and not the RFC 5246 form.
- IG 2.4.B, with SP 800-135 Rev. 1 §4.2.2 condition (1): the TLS 1.2 functions are used only within the TLS 1.2 protocol, and the TLS 1.3 functions only within the TLS 1.3 protocol.
- IG 2.4.B item 7: the TLS 1.3 KDF rows state the inputs the module checks: a secret of at least `Hash.length` bytes, a Derive-Secret output and transcript hash of exactly `Hash.length` bytes (RFC 8446 §7.1), and a non-empty HKDF-Expand-Label output of at most 255 × `Hash.length` bytes. The TLS 1.2 KDF rows state a pre-master secret of at least 112 bits (SP 800-131A Rev. 2, Table 9).
- IG 2.4.C: a TLS KDF success means the approved function ran on inputs inside those bounds, the gate passed and the state re-check passed.
- IG 2.4.C Additional Comment 3: the indicator statement excludes by name `tls12_extended_master_secret_internal`, `tls12_key_expansion_internal`, `tls13_hkdf_expand_label_internal` and `tls13_derive_secret_internal`, which exist for the power-up self-tests and algorithm testing, are not exported by the C library and are not for operator use.
- IG 9.5.A and 9.7.B: rows in the sensitive security parameter table for the pre-master secret, the master secret, the key block and the TLS 1.3 secrets, each with its zeroization.
- IG 2.4.A and 10.3.A: the C interface table gains the TLS 1.2 functions; the crate inventory names the functions as built; the self-test table names the new vector; the vendor-testing section drops the `kdf-components / tls` paragraph; the exported function count reads 343.

## Compatibility

- **Breaking for Rust callers of `oxicrypt-tls-kdf`:** `tls12_master_secret`, `tls12_prf` and their `_internal` forms are gone; `tls12_extended_master_secret` no longer fills a key block and takes the session hash as an array; every function refuses, at compile time, an HMAC outside the tested set. In this repository the callers are the ACVP harness and the crate's own `tests/internal_state_guard.rs`, both changed by this work.
- **Breaking for Rust code that names `Service::Tls12Kdf` or `Service::Tls13Kdf`.**
- **C callers:** the six TLS 1.2 functions are additions.
- **Breaking for Rust callers of `oxicrypt-tls-kdf`, from the amendment:** the eight derivation functions return `oxicrypt_kdf::KdfError`; the TLS 1.3 functions refuse a short secret and an empty output, Derive-Secret an output or transcript hash other than `L` bytes, and HKDF-Expand-Label reports an over-long output as `KdfError::OutputTooLong`, each leaving `out` untouched; TLS 1.2 key expansion reports an over-long key block as `KdfError::OutputTooLong`; the extended master secret refuses a pre-master secret under 14 bytes. In this repository the callers are the C library, the ACVP harness, the `oxicrypt` crate's tests and the crate's own tests, all changed by this work.
- **Breaking for C callers, at ABI 4,** with no signature change: the four `oxi_tls13_*` functions return `InvalidInput = 5` for a range past the top of the address space, an output overlapping an input, a `secret_len` below `H` and an `out_len` of 0 (which returned `0`), the two Derive-Secret functions also for an `out_len` or `transcript_hash_len` other than `H`; HKDF-Expand-Label returns `OutputTooLong = 12` in place of 5 for an over-long output; none of the four zeroizes `out` any longer on codes 6 and 5, or on code 1 returned before the derivation; the three `oxi_tls12_key_expansion_*` functions return 12 in place of 5 for a key block above 256 bytes; the three `oxi_tls12_extended_master_secret_*` functions return 5 for a pre-master secret under 14 bytes. `OXI_ABI_VERSION` stays 4 and `abi/v4.txt` is not edited. `CHANGELOG.md` states each under `## [Unreleased]` as breaking.
- **Breaking for the `oxicrypt` crate:** the TLS 1.3 and extended master secret methods return `Error::InvalidInput` for the inputs above.

## Rulings

The project's decisions on what the documents leave open, and on what leaves scope. The merge of this document approves each.

- The existing TLS 1.3 functions and TLS 1.2 key expansion, in scope, because the review brings every function into line with the new KDF functions: the four `oxi_tls13_*` functions make the span and disjointness checks, allocate nothing before the state, profile and length checks, leave the output untouched on every refusal and return 12 for an over-long output (ISC-360); the TLS 1.3 Rust functions leave `out` untouched on every refusal and return `OutputTooLong` for an over-long output (ISC-361); the TLS 1.3 functions refuse an empty secret and an empty output at every layer (ISC-362); TLS 1.2 key expansion returns `OutputTooLong` for an over-long key block at every layer (ISC-363).
- The Derive-Secret lengths and the TLS 1.2 pre-master secret minimum, in scope, each decided by an explicit document (Standards): `tls13_derive_secret` refuses an output or transcript hash other than `L` bytes at every layer (ISC-366); `tls12_extended_master_secret` refuses a pre-master secret under 14 bytes at every layer (ISC-367).
- `tls12_extended_master_secret_internal`, `tls12_key_expansion_internal`, `tls13_hkdf_expand_label_internal`, `tls13_derive_secret_internal`: their profile check is out of scope, because they are the ACVP harness's and the self-tests' entry points and must run where the profile refuses; the design question is issue #315. Their other checks follow the public functions, which share their code. Their success is not the approved service indicator, and the Security Policy excludes each by name (IG 2.4.C Additional Comment 3).
- ABI number: it stays 4. One ABI 5 cutover follows the crate reviews, with no release before it. The return codes this document changes take effect under ABI 4, and `CHANGELOG.md` states each as breaking. No return code is deferred to the ABI 5 cutover.
- Header contracts: those of the four `oxi_tls13_*` functions and the six `oxi_tls12_*` functions state the codes and order of **Failure paths**, because each contract names every code its function returns.
- The TLS 1.3 secret minimum is `L` bytes, not one byte: RFC 5869 §2.3 is explicit (Standards), and a document that is explicit decides.
- Error type: the eight derivation functions return `oxicrypt_kdf::KdfError`. `oxicrypt_module::Error` has no variant for an over-long output, and the documents are silent on the type. `KdfError` already carries a module error and `OutputTooLong`, is what every function of `oxicrypt-kdf` returns, and is what `oxicrypt-ffi` maps to code 12. Adding a variant to the module-wide `Error` was the alternative; it would give every service of the module a code only the KDFs use.

## Open risks

| # | Risk | Probe that settles it |
|---|---|---|
| R1 | The ACVP TLS 1.3 handler could pass an input the new refusals stop. Measured over the 30 cases of `vendor/nist/acvp-server/gen-val/json-files/TLS-v1.3-KDF-RFC8446/kat-slice.json` (15 SHA2-256, 15 SHA2-384) and `acvp-harness/src/handlers/tls13_kdf.rs`: every secret given to `tls13_derive_secret_internal` is an `[u8; L]` extract output, exactly `L`; every transcript hash is the group's own SHA-256 or SHA-384 output, exactly `L`; every Derive-Secret output is an `[u8; L]` buffer. No case falls below a new minimum or off a fixed length. The RFC 8448 tests and the TLS 1.3 self-test have not been measured the same way. | After the build, `cargo test -p acvp-harness tls13_kdf_rfc8446_round_trip` passes over its 30 cases, and `cargo test -p oxicrypt-tls-kdf tls13_kat_values_are_rfc_8448` and `boot_self_tests_all_pass` pass. |
| R2 | The ACVP TLS 1.2 handler could pass a pre-master secret under 14 bytes. Measured: the 18 cases of `vendor/nist/acvp-server/gen-val/json-files/TLS-v1.2-KDF-RFC7627/kat-slice.json` each carry a 48-byte pre-master secret, and the capability registers no pre-master length. A live ACVTS session has not been run against the narrowed function. | `cargo test -p acvp-harness tls12_kdf_rfc7627_round_trip` passes over its cases after the build; an ACVTS demonstration session for `TLS-v1.2 / KDF / RFC7627` passes. |
| R3 | A C caller that passes `out_len` 0 to a TLS 1.3 function, and checks for `0`, now gets 5 at the same ABI number. | Accepted by ruling; `CHANGELOG.md` names each changed code as breaking (ISC-360, ISC-362). |

## Out of scope

- A TLS 1.2 Finished function, and key exporters for TLS 1.2 (RFC 5705).
- TLS 1.0 and 1.1.
- A fixed list of TLS 1.3 labels.
- A C function that reports which service a profile refused.
- Admitting any TLS service under a CNSA profile.
- A minimum length for HMAC keys other than the TLS 1.2 pre-master secret, and anything in `oxicrypt-kdf` or `oxicrypt-hmac`, which `prd/key-derivation-approved-services.md` covers.
- Requiring the operational state at the `_internal` functions (issue #315).
- Safe methods in the `oxicrypt` crate for exported functions this work does not add or change (`ROADMAP.md`).
- Any change to the single approved mode of operation.
