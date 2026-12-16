# Key derivation offers each approved service in its approved domain

Status: approved, with its acceptance criteria in `ISA.md`, by the merge of the pull request that adds this file.

## Terms

- **KDF.** Key derivation function. This document covers three families: HKDF (SP 800-56C Rev. 2 §5, RFC 5869), the key-based KDFs of SP 800-108 Rev. 1 in counter, feedback and double-pipeline iteration mode (together, KBKDF), and PBKDF2 (SP 800-132).
- **PRF.** The pseudorandom function a KDF iterates. Here it is always HMAC over one of eleven hashes: SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/224, SHA-512/256, SHA3-224, SHA3-256, SHA3-384 and SHA3-512.
- **`L`.** The output length of the PRF in bytes: 20, 28, 32, 48 or 64. In the C interface the same number is written `H` (32, 48 or 64).
- **PRK.** The pseudorandom key HKDF-Extract produces and HKDF-Expand consumes. SP 800-56C Rev. 2 calls it the key-derivation key of the two-step method.
- **Key-derivation key.** The secret key input of an SP 800-108 KDF, written `K_IN` in that standard.
- **Fixed data.** The string `Label || 0x00 || Context || [L]_32` every SP 800-108 mode feeds the PRF, with `[L]_32` the output length in bits as a 32-bit big-endian integer.
- **Approved-service gate.** The two checks every approved function makes before it does anything: the module is in its operational state, and the active algorithm profile admits the service.
- **Algorithm profile.** The set of services the module will run, chosen once at initialisation and fixed for the life of the process: `Unrestricted`, `Cnsa1`, `Cnsa2` or `Migration`. `Cnsa1` and `Cnsa2` restrict the module to the two editions of the Commercial National Security Algorithm suite; `Migration` admits what either admits.
- **Service identifier.** A variant of `oxicrypt_module::Service`. The profile check is made against it, and a refusal carries it.
- **State re-check.** A fresh read of the module state made after a derivation and before its output is released. A failure zeroizes the output and returns not operational (ISO/IEC 19790 §7.3.3, output inhibited in the error state).
- **Zeroize.** Overwrite with zeros through `oxicrypt_zeroize`, whose stores the compiler may not remove.
- **CAST.** Cryptographic algorithm self-test, run at power-up against a fixed expected answer.
- **CAVP, ACVP.** NIST's Cryptographic Algorithm Validation Program, and the Automated Cryptographic Validation Protocol it tests through. A *capability* is what the module registers for testing.
- **Staging.** The C library's pattern of deriving into a buffer it owns and copying to the caller only on success (`staged_output` in `oxicrypt-ffi`).
- **Deprecated.** A C function that keeps working at the current ABI, is not for approved use, and is removed at the next ABI number. Its header comment says so in the form `src/abi_tests.rs` checks for the twelve deprecated SLH-DSA key generation functions: the word "Deprecated", the replacement's name, and "ABI 5".
- **Span check.** The check a C function makes of each pointer, in parameter order, the output included: NULL with a non-zero length gives `NullPointer = 10`; a length above `isize::MAX`, or a range that runs past the top of the address space, gives `InvalidInput = 5`. It is the check `span` in `src/aes.rs` makes.
- **Disjointness.** The output range shares no byte with any input range. An overlap gives `InvalidInput = 5`. It is the check `disjoint` makes.
- **Refusal.** A result decided before the derivation starts. A refusal writes nothing to the output and allocates nothing. A failure during or after the derivation is not a refusal: it zeroizes the output.
- **Rust counterpart.** The method of the `oxicrypt` crate that offers what a C function offers, with the same service, checks and refusals.

## Review scope

- `crates/oxicrypt-kdf`
- `crates/oxicrypt-ffi/src/lib.rs`: `oxi_hkdf*`
- `crates/oxicrypt-ffi/include/oxicrypt.h`: `oxi_hkdf*`, `oxi_kbkdf*`, `oxi_pbkdf2*`
- `oxicrypt/src/ops.rs`: `hkdf*`, `pbkdf2*`, `kbkdf*`
- `crates/oxicrypt-ffi/src/kdf.rs` (added by this feature)

The TLS key derivation functions of `oxicrypt-tls-kdf`, the C library and the `oxicrypt` crate are reviewed in `prd/tls-kdf.md`.

## Standards

| Design call | Document and clause | Verbatim quote | What it decides |
|---|---|---|---|
| A refusal writes nothing to the output | `ISO.IEC.19790-2012` 7.3.3 e) | "All output signals, indicators (e.g. error indicator), and status data (including return codes … used to indicate the status of a cryptographic module shall [03.11] exit via the "status output" interface." | A refusal is status, so it leaves by the return code alone and the data output stays as the caller passed it. This applies to the six existing HKDF C functions and to `Hkdf::extract`, `Hkdf::expand` and `hkdf_expand_internal`, as it already applies to every other KDF function. |
| A failure after the derivation zeroizes the output | `ISO.IEC.19790-2012` 7.3.3 b) | "All data output via the “data output” interface shall [03.07] be inhibited while performing manual entry, pre-operational self-tests, software/firmware loading and zeroisation; or when the cryptographic module is in an error state." | Derived bytes already in the output when a derivation fails or the state re-check fails are zeroized. Only this case writes to the output on an error. |
| The state and profile checks come before any work | `ISO.IEC.19790-2012` 7.10.1 | "The cryptographic module shall not [10.09] perform any cryptographic operations or output control and data via the control and data output interface while in an error state." | The six existing HKDF C functions and the fifteen new ones call `admit` before they stage or derive, and make every check before they allocate. A refused request allocates nothing. |
| Range and overlap refusal in the C functions | `ISO.IEC.19790-2012` 7.3.3 a) and b) | "All data (except control data entered via the control input interface) that is input to and processed by a cryptographic module … shall [03.05] enter via the "data input" interface. … All data (except status data output via the status output interface and control data output via the control output interface) that is output from a cryptographic module … shall [03.06] exit via the "data output" interface." | Input and output are separate interfaces. A C function refuses an output that shares a byte with an input, and any range it cannot address. The documents say nothing more specific about caller memory; the strongest choice consistent across the surface is the check the fifteen new functions and the six TLS 1.2 functions already make, so the six existing HKDF functions make it too. |
| HKDF-Extract refuses an empty input keying material | `NIST.SP.800-56Cr2` 5.1 | "Z – a byte string that represents the shared secret." | The input of the extraction step is a shared secret. An empty string is not one, so `Hkdf::extract`, `hkdf_sha512_extract_deprecated`, the three `oxi_hkdf_sha*_extract` functions and their Rust counterparts refuse it, as `Hkdf::derive` does. |
| The refusal costs no TLS 1.3 caller | `RFC.8446` 7.1 | "If a given secret is not available, then the 0-value consisting of a string of Hash.length bytes set to zeros is used." | The TLS 1.3 key schedule never passes an empty input keying material to HKDF-Extract, so the refusal blocks only misuse. |
| An empty output is refused | `NIST.SP.800-56Cr2` 5.1 | "L – A positive integer that indicates the length (in bits) of the secret keying material to be derived using the auxiliary PRF-based KDF during the execution of the key-expansion step" | The output length of the expansion step is positive. `Hkdf::expand`, `hkdf_expand_internal`, the HKDF expand C functions and their Rust counterparts refuse an empty output with `InvalidInput`, as `Hkdf::derive`, the SP 800-108 functions and PBKDF2 already do. |
| An over-long output is its own error | `NIST.SP.800-56Cr2` 5.1 | "An error event will occur during the execution of the KDF if L is too large." | Too long an output is a distinct condition with a distinct result: `KdfError::OutputTooLong` in Rust and `OutputTooLong = 12` in C, for every HKDF, PBKDF2 and KBKDF function. |
| The same in SP 800-108 | `NIST.SP.800-108r1-upd1` 4.1 | "If n > 2r−1, then output an error indicator and stop" | The KBKDF length check has its own error indicator, `OutputTooLong`. |
| No asymmetric key directly from KBKDF | `NIST.FIPS-140-3-IG` D.M, Resolution | "SP 800-108 KDFs may not be used to generate asymmetric keys directly." | The module cannot see what a caller does with KBKDF output, so the rule is a caller rule in the Security Policy, beside the SP 800-108 Rev. 1 rules. |
| The deprecated SHA-512 extract releases the PRK | `NIST.SP.800-56Cr2` 5.1, Notes | "Its value shall not be an output of the key-derivation procedure." | `oxi_hkdf_sha512_extract` writes the key-derivation key of HKDF-SHA-512 to the caller, which the standard forbids. It and `oxi_hkdf_sha512_expand` stop deriving: every call that passes the pointer and state checks returns `AlgorithmRestricted`, under every profile. |
| No non-approved function in the approved mode | `NIST.FIPS-140-3-IG` 2.4.A | "Non-approved security functions shall not be used in the approved mode of operation" | The module has one mode, and all four profiles are approved (`crates/oxicrypt-module/src/lib.rs`, `AlgorithmProfile`). There is no mode for the deprecated pair to run in, so it runs in none. |
| A success is only an approved service's | `NIST.FIPS-140-3-IG` 2.4.C, Additional Comment 3 | "The service indicator shall be consistent with the approved implementation of security algorithms with FIPS 140-3 requirements met" | No success return of the deprecated pair can be read as the approved HKDF-SHA-512 service, because none is returned. The success of `hkdf_expand_internal` or a hidden SP 800-108 function is not the approved indicator, and the Security Policy's indicator statement excludes them by name. |
| PBKDF2 for storage only, in the Rust documentation | `NIST.FIPS-140-3-IG` D.N | "keys derived from passwords, as shown in SP 800-132, may only be used in storage applications." | The rustdoc of `Pbkdf2` and `Pbkdf2::derive` states it, as the C contracts and the `oxicrypt` methods already do. |
| HKDF-Expand output bound | `RFC.5869` 2.3 | "L        length of output keying material in octets (<= 255*HashLen)" | Every HKDF-Expand, `hkdf_expand_internal` included, refuses more than 255 × `L` bytes with `OutputTooLong`. |

## What the standards require and what the module will do

`oxicrypt-kdf` holds the module's HKDF, KBKDF and PBKDF2 services. This work brings the crate and its interfaces into line with FIPS 140-3 Implementation Guidance (IG) of 2026-11-20 and the standards it points to.

- **PBKDF2 minimums.** SP 800-132 §5: "The kLen value shall be at least 112 bits in length." §5.1: "The length of the randomly-generated portion of the salt shall be at least 128 bits." §5.2: "A minimum iteration count of 1,000 is recommended." Appendix B lists the requirements CAVP and CMVP cannot test; from §5 it lists only "these passwords shall not be used directly as cryptographic keys", so the output and salt lengths are testable requirements. The module refuses a shorter output, a shorter salt, a lower iteration count and a password under 10 bytes, with an error and never a panic.
- **IG D.N.** The Security Policy states the SP 800-132 §5.4 options and their data-protection-key rules, the password length with an upper bound on the probability of guessing it, the iteration-count rule, and that keys derived from passwords are used only in storage applications.
- **KBKDF key.** SP 800-131A Rev. 2 §8: "The length of the key-derivation key shall be at least 112 bits." The module refuses a shorter key.
- **KBKDF encoding.** SP 800-108 Rev. 1 §4: "The length for each data field and their order shall be defined unambiguously." §6.4: "The encoding method shall be designed for unambiguous conversion of the combined input information to a unique bit string." The module refuses a label that contains a `0x00` byte, and in feedback mode an IV of any length other than `L`. Both together make the PRF input one-to-one.
- **Profiles.** Neither edition of CNSSP-15 names a password-based KDF, or a SHA-3 hash for a software module. Each KDF family and hash gates on an identifier of its own, so PBKDF2 and the SHA-3 KDFs are refused under every CNSA profile.
- **HKDF intermediate key.** SP 800-56C Rev. 2 §5.3: the key-derivation key "shall be destroyed (along with all other sensitive locally stored data) after its use. Its value shall not be an output of the key-derivation procedure." The general HKDF service runs in one call and never releases the PRK.
- **HKDF-Extract and HKDF-Expand.** IG 2.4.B item 7 makes the TLS 1.3 KDF of RFC 8446 §7.1 an approved component that "Shall only be used in the context of the TLS 1.3 protocol", tested as ACVP `TLS-v1.3 / KDF / RFC8446`, which covers SHA2-256 and SHA2-384. IG 2.4.C Additional Comment 3: an algorithm "shall not be considered as an approved implementation in the module if it does not have a CAVP certificate". The separate extract and expand functions are therefore offered for SHA-256 and SHA-384 only and gate on the TLS 1.3 KDF identifiers. The ACVP TLS 1.3 handler runs the module's own extract, and the TLS 1.3 KDF expands through the same code `Hkdf::expand` and `Hkdf::derive` run, so the TLS 1.3 test exercises one expand implementation. The two SHA-512 C functions are deprecated.
- **CAVP testing.** IG C.B requires every implemented combination for which CAVP testing exists to be tested. ACVP tests HKDF over SHA-1, which the module's capability does not register; the module offers no HKDF over SHA-1. The capability registers the feedback and double-pipeline form the public functions compute, with no counter.
- **Output inhibition.** ISO/IEC 19790 §7.3.3 inhibits output in the error state. Every KDF output passes a state re-check, and every C function that zeroizes a caller's buffer does so through `oxicrypt_zeroize`.
- **The validated library.** HKDF, PBKDF2 and the three SP 800-108 modes over SHA-256, SHA-384 and SHA-512 are exported from the signed C library and wrapped in the `oxicrypt` crate.

## User outcomes

1. **A developer using the signed library from C** derives keys with HKDF, PBKDF2 and the three SP 800-108 modes over HMAC-SHA-256, HMAC-SHA-384 or HMAC-SHA-512, through fifteen new functions. Each call either fills its output and returns `0`, or returns a code that says why and leaves no derived bytes in the output.
2. **A Rust developer using the `oxicrypt` crate**, which calls the signed library, makes the same fifteen derivations, and HKDF-Extract and HKDF-Expand over SHA-256 and SHA-384 for a TLS 1.3 key schedule, through safe methods that return zeroizing types, with no `unsafe` in their own code.
3. **A Rust developer who builds the module's crates into a program** derives HKDF output in one call that never exposes the PRK, cannot compile HKDF over HMAC-SHA-1 or a separate extract or expand over any hash but SHA-256 and SHA-384, and gets an error, never a panic and never a result, for any PBKDF2 or KBKDF input outside the approved domain.
4. **A caller refused by an algorithm profile** learns which service was refused. A caller of `oxicrypt-kdf` gets `AlgorithmRestricted` carrying the identifier of the family and hash it called, which prints as, for example, `PBKDF2-HMAC-SHA-384`, or for HKDF-Extract and HKDF-Expand `TLS 1.3 KDF (HMAC-SHA-384)`. A caller of the C library or the `oxicrypt` crate gets the code `6` or `Error::AlgorithmRestricted`, and the contract of the function it called names its one service.
5. **A C caller of `oxi_hkdf_sha512_extract` or `oxi_hkdf_sha512_expand`** finds them still declared, with unchanged signatures, marked Deprecated in the header with `oxi_hkdf_sha512` named as the replacement and ABI 5 as the number that removes them. They no longer derive: every call returns a refusal and leaves the output untouched.
7. **A caller of any KDF function, existing or new, in Rust, C or the `oxicrypt` crate,** meets one set of rules: an empty secret input and an empty output are refused, an over-long output is reported as too long, a C pointer range that cannot be addressed or that overlaps another is refused, and every refusal leaves the output as passed. The HKDF extract and expand functions follow these rules as the new functions do; the TLS key derivation functions follow them under `prd/tls-kdf.md`.
6. **An operator or auditor reading the Security Policy** finds one approved-service row per KDF identifier, the PBKDF2 statements IG D.N requires with their arithmetic, the caller rules of SP 800-56C Rev. 2 and SP 800-108 Rev. 1 the module cannot check, the restriction of extract and expand to the TLS 1.3 key schedule, and the indicator each KDF service gives.

## Interfaces

### Service identifiers in `oxicrypt-module`

One identifier per KDF family and hash. KBKDF has one identifier per hash, shared by its three modes, as today.

Retired, numbers not reused: `HkdfSha1 = 120`, `KbkdfCmacAes128 = 133`, `KbkdfCmacAes192 = 134`, `KbkdfCmacAes256 = 135`. No crate implements a CMAC-based KBKDF.

Kept, with values and printed names unchanged:

| Identifier | Value | Printed name |
|---|---|---|
| `HkdfSha256` | 121 | `HKDF-SHA-256` |
| `HkdfSha384` | 122 | `HKDF-SHA-384` |
| `HkdfSha512` | 123 | `HKDF-SHA-512` |
| `KbkdfHmacSha256` | 130 | `KBKDF-HMAC-SHA-256` |
| `KbkdfHmacSha384` | 131 | `KBKDF-HMAC-SHA-384` |
| `KbkdfHmacSha512` | 132 | `KBKDF-HMAC-SHA-512` |
| `Pbkdf2HmacSha1` | 140 | `PBKDF2-HMAC-SHA-1` |
| `Pbkdf2HmacSha224` | 141 | `PBKDF2-HMAC-SHA-224` |
| `Pbkdf2HmacSha256` | 142 | `PBKDF2-HMAC-SHA-256` |
| `Pbkdf2HmacSha384` | 143 | `PBKDF2-HMAC-SHA-384` |
| `Pbkdf2HmacSha512` | 144 | `PBKDF2-HMAC-SHA-512` |

Added. The values 381 to 500 are free; the new identifiers take three runs in it, one per family, in the hash order of the table above. They are written in the enum under the `oxicrypt-kdf` banner, as the ML-KEM key-expansion identifiers (660 to 662) are written under theirs.

| Identifier | Value | Printed name |
|---|---|---|
| `HkdfSha224` | 390 | `HKDF-SHA-224` |
| `HkdfSha512_224` | 391 | `HKDF-SHA-512/224` |
| `HkdfSha512_256` | 392 | `HKDF-SHA-512/256` |
| `HkdfSha3_224` | 393 | `HKDF-SHA3-224` |
| `HkdfSha3_256` | 394 | `HKDF-SHA3-256` |
| `HkdfSha3_384` | 395 | `HKDF-SHA3-384` |
| `HkdfSha3_512` | 396 | `HKDF-SHA3-512` |
| `KbkdfHmacSha1` | 400 | `KBKDF-HMAC-SHA-1` |
| `KbkdfHmacSha224` | 401 | `KBKDF-HMAC-SHA-224` |
| `KbkdfHmacSha512_224` | 402 | `KBKDF-HMAC-SHA-512/224` |
| `KbkdfHmacSha512_256` | 403 | `KBKDF-HMAC-SHA-512/256` |
| `KbkdfHmacSha3_224` | 404 | `KBKDF-HMAC-SHA3-224` |
| `KbkdfHmacSha3_256` | 405 | `KBKDF-HMAC-SHA3-256` |
| `KbkdfHmacSha3_384` | 406 | `KBKDF-HMAC-SHA3-384` |
| `KbkdfHmacSha3_512` | 407 | `KBKDF-HMAC-SHA3-512` |
| `Pbkdf2HmacSha512_224` | 410 | `PBKDF2-HMAC-SHA-512/224` |
| `Pbkdf2HmacSha512_256` | 411 | `PBKDF2-HMAC-SHA-512/256` |
| `Pbkdf2HmacSha3_224` | 412 | `PBKDF2-HMAC-SHA3-224` |
| `Pbkdf2HmacSha3_256` | 413 | `PBKDF2-HMAC-SHA3-256` |
| `Pbkdf2HmacSha3_384` | 414 | `PBKDF2-HMAC-SHA3-384` |
| `Pbkdf2HmacSha3_512` | 415 | `PBKDF2-HMAC-SHA3-512` |

The enum holds 282 identifiers, from 265: 265 − 4 + 21.

Profiles. `Unrestricted` admits all 32. `Cnsa1` admits `HkdfSha384` and `KbkdfHmacSha384`. `Cnsa2` admits `HkdfSha384`, `HkdfSha512`, `KbkdfHmacSha384` and `KbkdfHmacSha512`. `Migration` admits their union. No PBKDF2 identifier and no SHA-224 or SHA-3 identifier is admitted under any CNSA profile. The changes to what runs, against today:

| Instantiation | `Cnsa1` before → after | `Cnsa2` before → after |
|---|---|---|
| PBKDF2 over SHA-384 | runs → refused | runs → refused |
| PBKDF2 over SHA-512 | refused → refused | runs → refused |
| PBKDF2 over SHA3-384 | runs → refused | runs → refused |
| PBKDF2 over SHA3-512 | refused → refused | runs → refused |
| HKDF and KBKDF over SHA3-384 | runs → refused | runs → refused |
| HKDF and KBKDF over SHA3-512 | refused → refused | runs → refused |
| HKDF-Extract and HKDF-Expand over SHA-384, in Rust (`Hkdf::extract`, `Hkdf::expand`) and C (`oxi_hkdf_sha384_extract`, `oxi_hkdf_sha384_expand`) | runs → refused | runs → refused |

`Migration` changes wherever either column does. Every other instantiation keeps its admission under every profile: HKDF-Extract and HKDF-Expand over SHA-256 were refused under every CNSA profile and stay so, now on `Tls13KdfSha256`; the deprecated SHA-512 pair is refused under every profile (**The deprecated SHA-512 extract and expand**).

### Rust interface of `oxicrypt-kdf`

`PrfHmac` loses its `KDF_SERVICE` constant and keeps its three methods. Four traits carry the identifiers and bounds, each sealed by a private supertrait so that code outside the crate cannot implement it:

```rust
pub trait HkdfPrf<const L: usize>: PrfHmac<L> + sealed::Sealed {
    const SERVICE: Service;
}
pub trait HkdfTls13Prf<const L: usize>: HkdfPrf<L> {
    const TLS13_SERVICE: Service;
}
pub trait KbkdfPrf<const L: usize>: PrfHmac<L> + sealed::Sealed {
    const SERVICE: Service;
}
pub trait Pbkdf2Prf<const L: usize>: PrfHmac<L> + sealed::Sealed {
    const SERVICE: Service;
}
```

`HkdfPrf` is implemented for the ten HMAC types other than `HmacSha1`; `HkdfTls13Prf` for `HmacSha256` and `HmacSha384` only; `KbkdfPrf` and `Pbkdf2Prf` for all eleven. Each `SERVICE` is the identifier of its family and hash from the tables above. `TLS13_SERVICE` is `Service::Tls13KdfSha256` for `HmacSha256` and `Service::Tls13KdfSha384` for `HmacSha384`, the existing TLS 1.3 KDF identifiers (245 and 246). `HkdfTls13Prf` inherits the seal from `HkdfPrf`.

| Item | Before | After |
|---|---|---|
| `Hkdf<P, L>` | handle holding the PRK, `P: PrfHmac<L>` | zero-sized, `P: HkdfPrf<L>`, no `Drop` |
| `Hkdf::derive` | none | one-call HKDF, writes `okm` |
| `Hkdf::extract` | returns a handle; any hash; gated on the HKDF identifier | writes the PRK to `prk_out`; `P: HkdfTls13Prf<L>`; gated on `P::TLS13_SERVICE` |
| `Hkdf::expand` | method on the handle; any hash; gated on the HKDF identifier | takes the PRK by reference; `P: HkdfTls13Prf<L>`; gated on `P::TLS13_SERVICE` |
| `Hkdf::from_prk`, `Hkdf::prk` | public | removed |
| `hkdf_sha512_extract_deprecated`, `hkdf_sha512_expand_deprecated` | none | hidden, deprecated, for `oxicrypt-ffi` only |
| `hkdf_expand_internal` | none | hidden; the one HKDF-Expand loop, shared with `oxicrypt-tls-kdf` |
| `Sp800_108Counter::derive_internal`, `Sp800_108Feedback::derive_internal`, `Sp800_108DoublePipeline::derive_internal` | crate-private; their only callers are the public `derive` functions | removed; each public `derive` calls its private body directly |
| `HkdfSha1`, `hkdf_self_test_sha1` | public | removed |
| `Sp800_108Counter`, `Sp800_108Feedback`, `Sp800_108DoublePipeline` | `P: PrfHmac<L>` | `P: KbkdfPrf<L>`; `derive` signatures unchanged |
| `Pbkdf2` | `P: PrfHmac<L>`; `derive(password, salt, c, out)`, panics on `c == 0` | `P: Pbkdf2Prf<L>`; `derive(password, salt, iterations, out)`, no panic |
| `KdfError` | `Module(Error)`, `OutputTooLong` | unchanged |

```rust
impl<P: HkdfPrf<L>, const L: usize> Hkdf<P, L> {
    pub fn derive(salt: Option<&[u8]>, ikm: &[u8], info: &[u8], okm: &mut [u8])
        -> Result<(), KdfError>;
}
impl<P: HkdfTls13Prf<L>, const L: usize> Hkdf<P, L> {
    pub fn extract(salt: Option<&[u8]>, ikm: &[u8], prk_out: &mut [u8; L])
        -> Result<(), KdfError>;
    pub fn expand(prk: &[u8; L], info: &[u8], okm: &mut [u8]) -> Result<(), KdfError>;
}

#[doc(hidden)]
#[deprecated(note = "use `HkdfSha512::derive`; serves `oxi_hkdf_sha512_extract` until ABI 5")]
pub fn hkdf_sha512_extract_deprecated(salt: Option<&[u8]>, ikm: &[u8], prk_out: &mut [u8; 64])
    -> Result<(), KdfError>;
#[doc(hidden)]
#[deprecated(note = "use `HkdfSha512::derive`; serves `oxi_hkdf_sha512_expand` until ABI 5")]
pub fn hkdf_sha512_expand_deprecated(prk: &[u8; 64], info: &[u8], okm: &mut [u8])
    -> Result<(), KdfError>;

#[doc(hidden)]
pub fn hkdf_expand_internal<P: PrfHmac<L>, const L: usize>(prk: &[u8], info: &[u8], okm: &mut [u8])
    -> Result<(), KdfError>;

impl<P: KbkdfPrf<L>, const L: usize> Sp800_108Counter<P, L> {
    pub fn derive(key: &[u8], label: &[u8], context: &[u8], out: &mut [u8])
        -> Result<(), KdfError>;
}
impl<P: KbkdfPrf<L>, const L: usize> Sp800_108Feedback<P, L> {
    pub fn derive(key: &[u8], iv: &[u8], label: &[u8], context: &[u8], out: &mut [u8])
        -> Result<(), KdfError>;
}
impl<P: KbkdfPrf<L>, const L: usize> Sp800_108DoublePipeline<P, L> {
    pub fn derive(key: &[u8], label: &[u8], context: &[u8], out: &mut [u8])
        -> Result<(), KdfError>;
}

impl<P: Pbkdf2Prf<L>, const L: usize> Pbkdf2<P, L> {
    pub fn derive(password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8])
        -> Result<(), KdfError>;
}
```

`Hkdf::derive` is the approved general HKDF service. It runs extract into a zeroizing local, expands from it, and zeroizes it before returning on every path; the PRK is never written to caller memory. A `None` salt means `L` zero bytes (RFC 5869 §2.2); an empty `Some` salt gives the same result, because HMAC pads a short key with zeros (FIPS 198-1 §4).

`Hkdf::extract` and `Hkdf::expand` are for the TLS 1.3 key schedule (RFC 8446 §7.1), which needs HKDF-Extract on its own. Their rustdoc and the Security Policy confine them to it. They gate on `P::TLS13_SERVICE`, the TLS 1.3 KDF identifier of their hash, because the test that covers them is the TLS 1.3 KDF component of IG 2.4.B item 7, and a refusal carries that identifier. No CNSA profile admits a TLS KDF identifier, so both are refused under `Cnsa1`, `Cnsa2` and `Migration`, where the one-call `Hkdf::derive` serves.

The two deprecated SHA-512 functions keep their signatures and derive nothing: each returns `NotOperational` when the module is not operational and otherwise `KdfError::Module(Error::AlgorithmRestricted { service: Service::HkdfSha512 })`, under every profile, leaving its output untouched (**The deprecated SHA-512 extract and expand**). They are not approved services. Their only caller is `oxicrypt-ffi`, which calls them under `#[allow(deprecated)]` as it calls the deprecated SLH-DSA seed functions. They are removed with the two C functions at ABI 5.

`hkdf_expand_internal` is the only HKDF-Expand loop in the module (RFC 5869 §2.3: `T(i) = HMAC(PRK, T(i−1) || info || i)`). Its body opens with `require_self_test_started()?;`, the guard of every public hidden function. It then refuses an empty `okm` with `KdfError::Module(Error::InvalidInput)` and an `okm` longer than 255 × `L` with `KdfError::OutputTooLong`, in that order, each leaving `okm` untouched; and otherwise fills `okm`, holding each block in `Zeroizing`. On a PRF error it zeroizes `okm` and returns the error. It makes no state re-check: its callers do. It takes the key as a slice because the TLS 1.3 functions take their secret as one. Its callers are `Hkdf::expand_checked` and `Hkdf::derive_checked` (below), and `oxicrypt_tls_kdf`'s HKDF-Expand-Label body (`prd/tls-kdf.md`). It is not an approved service.

The feedback IV is `K(0)` of SP 800-108 Rev. 1 §4.2. SP 800-108 Rev. 1 §4, item 5: its length "should be specified by the application or protocol using the key-derivation function". The module specifies it: exactly `L` bytes. The first PRF input is `IV || Label || 0x00 || Context || [L]_32`, so with an IV of variable length IV `61` with label `62 63` and IV `61 62` with label `63` would give the same input.

The public feedback and double-pipeline functions keep the form with no counter (`K(i) = PRF(K_IN, K(i−1) || FixedData)` and `K(i) = PRF(K_IN, A(i) || FixedData)`). The counter mode keeps its 32-bit counter before the fixed data.

The hidden functions the self-tests and the ACVP harness use keep their signatures, with the bound changed to `KbkdfPrf<L>`. They take pre-built fixed data, make none of the public functions' input checks, open with `require_self_test_started()?;`, and are not approved services:

```rust
impl<P: KbkdfPrf<L>, const L: usize> Sp800_108Counter<P, L> {
    #[doc(hidden)]
    pub fn derive_with_fixed_data_internal(key: &[u8], fixed_data: &[u8], out: &mut [u8])
        -> Result<(), KdfError>;
}
impl<P: KbkdfPrf<L>, const L: usize> Sp800_108Feedback<P, L> {
    #[doc(hidden)]
    pub fn derive_with_fixed_data_internal(key: &[u8], iv: &[u8], fixed_data: &[u8], out: &mut [u8])
        -> Result<(), KdfError>;
    #[doc(hidden)]
    pub fn derive_with_counter_internal(key: &[u8], iv: &[u8], fixed_data: &[u8],
        counter_length_bits: u32, out: &mut [u8]) -> Result<(), KdfError>;
}
impl<P: KbkdfPrf<L>, const L: usize> Sp800_108DoublePipeline<P, L> {
    #[doc(hidden)]
    pub fn derive_with_fixed_data_internal(key: &[u8], fixed_data: &[u8], out: &mut [u8])
        -> Result<(), KdfError>;
    #[doc(hidden)]
    pub fn derive_with_counter_internal(key: &[u8], fixed_data: &[u8],
        counter_length_bits: u32, out: &mut [u8]) -> Result<(), KdfError>;
}
```

`Pbkdf2::derive_internal` and `Hkdf::derive_internal` are private to the crate. The KBKDF `derive_internal` functions are removed. The private `_unwiped` bodies and the wrappers that zeroize after them (`Hkdf::expand_internal_unwiped`, the three `derive_with_fixed_data_pieces_unwiped`, the two `derive_with_counter_internal_unwiped` and `Pbkdf2::derive_internal_unwiped`) are replaced by the `_checked` bodies below, which zeroize themselves.

The five hidden functions make the checks they make today, in today's order, in their own code before calling their body; the body then derives and re-checks. Rows 2 to 6 zeroize `out` on refusal, as today:

| # | Condition | Result |
|---|---|---|
| 1 | `require_self_test_started` refuses | `KdfError::Module(Error::NotOperational { current })`; `out` untouched |
| 2 | `out` is empty | `Ok(())` |
| 3 | `derive_with_counter_internal` only: `counter_length_bits` not 8, 16, 24 or 32 | `KdfError::Module(Error::InvalidInput)`; `out` holds zeros |
| 4 | Feedback and double pipeline: `out.len() × 8` does not fit in 32 bits | `KdfError::OutputTooLong`; `out` holds zeros |
| 5 | `derive_with_counter_internal`: the block count exceeds 2^`counter_length_bits` − 1. Counter `derive_with_fixed_data_internal`: the block count exceeds 2^32 − 1 | `KdfError::OutputTooLong`; `out` holds zeros |
| 6 | The PRF fails | its error; `out` holds zeros |
| 7 | The re-check, `require_self_test_started`, fails | `KdfError::Module(Error::NotOperational { current })`; `out` holds zeros |

The public power-up self-test functions are generated by the crate's four KAT macros and one function: `hkdf_self_test_<hash>` for the ten HKDF hashes, `kbkdf_counter_self_test_<hash>`, `kbkdf_feedback_self_test_<hash>` and `kbkdf_dp_self_test_<hash>` for the eleven KBKDF hashes, and `pbkdf2_self_test_sha224`: 44 functions, each `pub fn() -> Result<(), SelfTestFailure>`, the entries of `KATS`. With them the crate's public functions are: `Hkdf::derive`, `Hkdf::extract`, `Hkdf::expand`, the two deprecated functions, `hkdf_expand_internal`, the three SP 800-108 `derive` functions, the five hidden functions above, `Pbkdf2::derive` and the 44 self-tests, 59 in all.

#### Private bodies and the state re-check

Each derivation has one generic private body that takes the state re-check as a parameter. `oxicrypt-tls-kdf` has this shape already (`tls13_hkdf_expand_label_checked`, whose first parameter is `output_check: OutputCheck`); this crate declares its own private alias of the same name and definition, because that one is private to its crate. Every public and hidden derivation function except `hkdf_expand_internal` and the two deprecated SHA-512 functions, which call no body, is its gate and input checks followed by a call to its body, so a stand-in PRF in the crate's unit tests reaches every body. The public functions pass `require_operational_for_output`; the hidden and crate-private functions pass `require_self_test_started`. Each body derives into the caller's buffer, calls `output_check`, and on any failure zeroizes the buffer for its full length before returning the error. Bodies make no input checks. `Hkdf::expand_checked` and `Hkdf::derive_checked` expand through `hkdf_expand_internal`.

```rust
type OutputCheck = fn() -> Result<(), Error>;

impl<P: HkdfPrf<L>, const L: usize> Hkdf<P, L> {
    fn derive_checked(output_check: OutputCheck, salt: Option<&[u8]>, ikm: &[u8], info: &[u8], okm: &mut [u8])
        -> Result<(), KdfError>;
    fn extract_checked(output_check: OutputCheck, salt: Option<&[u8]>, ikm: &[u8], prk_out: &mut [u8; L])
        -> Result<(), KdfError>;
    fn expand_checked(output_check: OutputCheck, prk: &[u8; L], info: &[u8], okm: &mut [u8])
        -> Result<(), KdfError>;
    pub(crate) fn derive_internal(salt: Option<&[u8]>, ikm: &[u8], info: &[u8], okm: &mut [u8])
        -> Result<(), KdfError>;
}
// Sp800_108Counter and Sp800_108DoublePipeline:
    fn derive_checked(output_check: OutputCheck, key: &[u8], fixed_data: &[&[u8]], out: &mut [u8])
        -> Result<(), KdfError>;
// Sp800_108Feedback:
    fn derive_checked(output_check: OutputCheck, key: &[u8], iv: &[u8], fixed_data: &[&[u8]], out: &mut [u8])
        -> Result<(), KdfError>;
// The counter-bearing forms the harness uses. Sp800_108Feedback:
    fn derive_with_counter_checked(output_check: OutputCheck, key: &[u8], iv: &[u8], fixed_data: &[u8],
        counter_length_bits: u32, out: &mut [u8]) -> Result<(), KdfError>;
// Sp800_108DoublePipeline:
    fn derive_with_counter_checked(output_check: OutputCheck, key: &[u8], fixed_data: &[u8],
        counter_length_bits: u32, out: &mut [u8]) -> Result<(), KdfError>;
// Pbkdf2:
    fn derive_checked(output_check: OutputCheck, password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8])
        -> Result<(), KdfError>;
```

`Hkdf::derive_internal` calls `require_self_test_started`, refuses an `okm` longer than 255 × `L` with `OutputTooLong`, returns `Ok(())` for an empty `okm`, and calls `derive_checked(require_self_test_started, …)`. `Pbkdf2::derive_internal` refuses `iterations == 0` with `InvalidInput` and makes no other input check.

#### Secrets returned by value

No public function or public trait method of this crate returns secret bytes by value or a type that holds them, with one named exception: the hidden trait `PrfHmac`, whose `prf_new` returns a keyed HMAC and whose `prf_finalize` returns the MAC, both by value because `oxicrypt-hmac` does. That exception is tracked module-wide in issue #314 and nothing is claimed for it here.

### Secrets

- Every derived output is written to a caller buffer. A refusal before the derivation leaves the buffer as the caller passed it. A failed derivation or a failed state re-check zeroizes the buffer for its full length.
- The HKDF PRK of `derive` and every per-block intermediate of HKDF, the three SP 800-108 modes and PBKDF2 live in `oxicrypt_zeroize::Zeroizing`, zeroized on every return, whether bound by `let` or assigned later. The crate's private `Wiped` type, which duplicates it, is removed, so the drop behaviour rests on one type and on `oxicrypt-zeroize`'s test `zeroizing_wipes_on_drop`, which observes it. `oxicrypt-kdf` forbids unsafe code and cannot observe a drop itself.
- `extract` writes the PRK to `prk_out`; from then on the caller owns it and zeroizes it.

### `oxicrypt-tls-kdf`

`oxicrypt-tls-kdf` expands through `hkdf_expand_internal`, as `prd/tls-kdf.md` specifies. Its doc examples and its test stand-in that implement `PrfHmac` lose their `KDF_SERVICE` line, and every comment in `crates/oxicrypt-tls-kdf/src/` is read under **Comments in touched files**.

### C interface

Fifteen functions are added at ABI 4. `<hash>` is `sha256`, `sha384` or `sha512`; `H` is 32, 48 or 64.

```c
int oxi_hkdf_<hash>(
    const uint8_t *salt, size_t salt_len,        /* NULL with 0 bytes: H zero bytes */
    const uint8_t *ikm, size_t ikm_len,
    const uint8_t *info, size_t info_len,
    uint8_t *okm_out, size_t okm_len);           /* 1 to 255 × H */

int oxi_pbkdf2_hmac_<hash>(
    const uint8_t *password, size_t password_len,
    const uint8_t *salt, size_t salt_len,
    uint32_t iterations,
    uint8_t *key_out, size_t key_len);           /* 14 to 16,320 */

int oxi_kbkdf_counter_hmac_<hash>(
    const uint8_t *key, size_t key_len,
    const uint8_t *label, size_t label_len,
    const uint8_t *context, size_t context_len,
    uint8_t *out, size_t out_len);               /* 1 to 16,320 */

int oxi_kbkdf_feedback_hmac_<hash>(
    const uint8_t *key, size_t key_len,
    const uint8_t *iv, size_t iv_len,            /* exactly H bytes */
    const uint8_t *label, size_t label_len,
    const uint8_t *context, size_t context_len,
    uint8_t *out, size_t out_len);               /* 1 to 16,320 */

int oxi_kbkdf_double_pipeline_hmac_<hash>(
    const uint8_t *key, size_t key_len,
    const uint8_t *label, size_t label_len,
    const uint8_t *context, size_t context_len,
    uint8_t *out, size_t out_len);               /* 1 to 16,320 */
```

Each body, in a new `src/kdf.rs`, follows the TLS 1.2 functions of `crates/oxicrypt-ffi/src/tls12.rs`: pointer spans, disjointness, `admit` with the function's service, the input checks and the output-length check, then `staged_output` with a cap of the function's maximum output plus one byte, calling the gated Rust function. Every check, the output-length check included, comes before staging, so a refused request allocates nothing. A staged buffer is at most 16,320 bytes. `staged_output` allocates it with `vec!`, which aborts the process if the allocator cannot supply it; the abort happens before anything is written to the caller's buffer. Every staged C function in the library behaves this way. Each header contract states its buffer sizes, every result code in order, and the service it is gated on by printed name.

The six existing functions:

- Each of the six calls `admit` with its service before it stages or computes anything, so codes 1 and 6 leave its output untouched, as they do now; the gated Rust function then runs inside staging (expand) or into a module buffer copied through `write_out` (extract).
- `oxi_hkdf_sha256_extract`, `oxi_hkdf_sha256_expand`, `oxi_hkdf_sha384_extract` and `oxi_hkdf_sha384_expand` call the new Rust `extract` and `expand`. Their contracts state every result code they return, that they are for the TLS 1.3 key schedule only, and that they are gated on `TLS 1.3 KDF (HMAC-SHA-256)` or `TLS 1.3 KDF (HMAC-SHA-384)` and refused under every CNSA profile. The SHA-384 contracts name `oxi_hkdf_sha384` as the function to call under `Cnsa1`, `Cnsa2` and `Migration`; HKDF over SHA-256 is refused under every CNSA profile in every form.
- `oxi_hkdf_sha512_extract` and `oxi_hkdf_sha512_expand` derive nothing and return `AlgorithmRestricted = 6` after their pointer and state checks, under every profile (**The deprecated SHA-512 extract and expand**). Their header comments read, in the SLH-DSA form: "Deprecated: use [`oxi_hkdf_sha512`] … so this function is not the approved HKDF service. It is removed at ABI 5, the next ABI number.", and state every result code.
- All six make the span check and disjointness, refuse an empty input keying material (extract) or an empty output (expand), and leave the output untouched on every refusal, as **Changes that bring the existing functions into line** states.
- All six keep their signatures and their successful outputs. Two further behaviours change. When the derivation fails or the module leaves `Operational` before the output is copied, the output now holds zeros for its full length; today extract returns without writing. And the four SHA-256 and SHA-384 functions gate on the TLS 1.3 KDF identifiers, so under `Cnsa1`, `Cnsa2` and `Migration` the two SHA-384 functions now return `AlgorithmRestricted = 6`, where today they run; the two SHA-256 functions return 6 there as today.

`zero_out` in `crates/oxicrypt-ffi/src/lib.rs` zeroizes through `oxicrypt_zeroize::zeroize` over a slice built from the caller's pointer, in place of `core::ptr::write_bytes`. The source scan `no_raw_output_copies` in `src/rbg.rs` flags a slice from `from_raw_parts_mut` handed to a call; `zero_out` moves from its `WRITE_BYTES_ALLOWED` list to its `HANDED_ON_ALLOWED` list, with the reason that the slice views the caller's buffer only to zeroize it, as `wipe_and_free`'s entry gives for its own slice. Every C function that clears a caller's buffer goes through it: through `staged_output`, the three HKDF expand functions, the four TLS 1.3 functions, the six TLS 1.2 functions and the fifteen new functions; directly, the two ECDH and the DH-3072 key pair functions, the twelve deprecated SLH-DSA key generation functions and the AES write path in `src/aes.rs`. No code or output changes for any of them.

`OXI_ABI_VERSION` stays 4, no line of `abi/v4.txt` is edited, the fifteen lines are appended, and the export count goes from 343 to 358 (357 `oxi_*` functions and `lama_manifest`). The deprecated pair stays exported and counted.

### Rust interface of the `oxicrypt` crate

Methods on `Module`, each documented with the service it is gated on:

```rust
// <hash> is sha256, sha384 or sha512; H is 32, 48 or 64.
pub fn hkdf_<hash>(self, salt: Option<&[u8]>, ikm: &[u8], info: &[u8], len: usize)
    -> Result<Okm, Error>;
pub fn pbkdf2_hmac_<hash>(self, password: &[u8], salt: &[u8], iterations: u32, len: usize)
    -> Result<Okm, Error>;
pub fn kbkdf_counter_hmac_<hash>(self, key: &[u8], label: &[u8], context: &[u8], len: usize)
    -> Result<Okm, Error>;
pub fn kbkdf_feedback_hmac_<hash>(self, key: &[u8], iv: &[u8], label: &[u8], context: &[u8],
    len: usize) -> Result<Okm, Error>;
pub fn kbkdf_double_pipeline_hmac_<hash>(self, key: &[u8], label: &[u8], context: &[u8],
    len: usize) -> Result<Okm, Error>;

// Added for SHA-256; the SHA-384 pair exists and changes only its PRK type.
pub fn hkdf_sha256_extract(self, salt: Option<&[u8]>, ikm: &[u8]) -> Result<HkdfSha256Prk, Error>;
pub fn hkdf_sha256_expand(self, prk: &HkdfSha256Prk, info: &[u8], len: usize)
    -> Result<Okm, Error>;
```

Seventeen methods are added: fifteen derivations and the SHA-256 extract and expand. The SHA-384 extract and expand change their PRK type to `HkdfSha384Prk`. No method wraps the deprecated SHA-512 pair: a wrapper would invite new use of a function on its way out.

Types. `HkdfPrk` is renamed `HkdfSha384Prk`, and `HkdfSha256Prk` (32 bytes) is added. Both are declared with `boxed_secret!`, so a move carries a pointer and not the secret, as for `Tls12MasterSecret`. `Okm` is the existing zeroizing output type.

Constants added: `HKDF_SHA256_PRK_LEN` (32), `HKDF_SHA256_MAX_OKM_LEN` (8,160), `HKDF_SHA512_MAX_OKM_LEN` (16,320) and `KDF_MAX_OUT_LEN` (16,320), the bound of the PBKDF2 and KBKDF methods.

The extract and expand methods are documented as for the TLS 1.3 key schedule only, gated on `TLS 1.3 KDF (HMAC-SHA-256)` or `TLS 1.3 KDF (HMAC-SHA-384)` and refused under every CNSA profile; the SHA-384 methods name `hkdf_sha384` as the method to call there. `examples/quickstart.rs` uses `hkdf_sha384`. `tests/bounds.rs`'s `hkdf_expand_over_the_bound_allocates_nothing_for_it`, which runs under `Cnsa2`, calls `hkdf_sha384` in place of the extract and expand pair, which `Cnsa2` refuses. In `tests/operational.rs`, whose `module()` initialises under `Cnsa2`, `hkdf_sha384_known_answer` and `hkdf_sha384_output_bound` and every new test of a method `Cnsa2` refuses (the four SHA-256 and SHA-384 extract and expand methods, `hkdf_sha256`, the three PBKDF2 methods and the three SHA-256 KBKDF methods) run through `common::run_in_child` in a child initialised under `Unrestricted`.

### Power-up self-tests

`oxicrypt_kdf::KATS` goes from 45 to 44 entries: ten HKDF, 33 KBKDF, one PBKDF2. The HKDF-SHA-1 test is removed with the service. The ten HKDF tests run the one-call derivation through `Hkdf::derive_internal`, which covers extract and expand (IG 10.3.A, a two-step KDF CAST with its auxiliary function); no self-test calls a separate extract. The KBKDF and PBKDF2 tests keep their vectors. The PBKDF2 CAST keeps its iteration count of 398, which IG 10.3.A item 8 permits ("The Iteration Count parameter does not need to be among those supported by the module in the approved mode but shall be at least two"), and runs through `Pbkdf2::derive_internal`, which does not apply the iteration floor. Comment changes in `src/pbkdf2_cast_vector.rs` are made in its generator, `scripts/ml_kem_ml_dsa_pbkdf_cast_extract.py`, because `scripts/check-cast-vectors.py` compares the file with the generator's output byte for byte.

### ACVP harness

- `pbkdf_capability`: `iterationCount` 1,000 to 10,000, `passwordLen` 10 to 128, `keyLen` and `saltLen` unchanged (112 to 4,096 bits and 128 to 4,096 bits), all eleven hashes.
- `kbkdf_capability`: counter mode unchanged. Feedback and double pipeline each register `fixedDataOrder` `"none"` with `counterLength` 0, the form the public functions compute, in addition to `"before fixed data"` with 32. Feedback registers `supportsEmptyIv: false` and `requiresEmptyIv: false`. Every NIST feedback vector held has an IV of `L` bytes for its hash. The handler already dispatches both counter locations.
- `kda_hkdf` handler: calls `Hkdf::derive` for each of its ten hashes. Its capability is unchanged. The comment and error text that say SHA-1 is outside SP 800-56C Rev. 2 are replaced by a statement that the module offers no HKDF over SHA-1.
- `tls13_kdf` handler: calls `Hkdf::<P, L>::extract` with `P: Tls13Prf<L> + HkdfTls13Prf<L>`, and its private `hkdf_extract` is removed.
- The PBKDF2 vector slice `vendor/nist/acvp-server/gen-val/json-files/PBKDF-1.0/kat-slice.json` is replaced. `acvp-harness/tests/gen_pbkdf2_slice.rs`, which computed it with the module itself, is removed. A new `scripts/gen-kdf-vectors.py` computes the replacement with Python's standard-library `hashlib.pbkdf2_hmac`, which shares no code with the module, and refuses to write unless its answer for the NIST CAST case (ACVP-Server `PBKDF-1.0`, tgId 1, tcId 24) equals the NIST answer. The slice holds eleven groups, one per hash, of three cases each. Case 1 of each group sits at every minimum: password 10 bytes, salt 16 bytes, 1,000 iterations, output 14 bytes. Cases 2 and 3 cover password 128 bytes, salt 512 bytes, 1,001 iterations and outputs of `L` and 512 bytes.
- The same script writes further answers to `crates/oxicrypt-kdf/tests/data/kdf_boundary_vectors.json` and the C header `crates/oxicrypt-ffi/tests/c-integration/kdf_boundary_vectors.h`: for SHA-256, SHA-384 and SHA-512, the all-minimum PBKDF2 case of the slice, PBKDF2 at 16,320 bytes (1,000 iterations) from `hashlib.pbkdf2_hmac`, one-call HKDF at 255 × `H` bytes, and each SP 800-108 mode at 1 and 16,320 bytes, the last two computed with `hmac` from the formulas of SP 800-108 Rev. 1 §4.1 to §4.3 in the forms this document fixes. Before writing it asserts that its HKDF matches the NIST KDA case of each hash and its counter mode the NIST `KDF-1.0` counter case of each hash. `--check` regenerates both files and the slice and compares.

### Other places that name the changed items

| Crate or directory | Files | Why each changes |
|---|---|---|
| `crates/oxicrypt-module` | `src/lib.rs`, `README.md` | The `Service` identifiers, their `Display`, the profile gates and their tests; the indicator and zeroization statements. |
| `crates/oxicrypt-kdf` | `src/lib.rs`, `README.md`, `tests/`, `tests/data/kdf_boundary_vectors.json` | The interface, bodies, refusals and self-tests above; `Wiped` and the `_unwiped` bodies go; the unit tests of the public feedback function, which use a 16-byte IV, move to an IV of `L` bytes; new tests and the boundary answers. |
| `crates/oxicrypt-kdf/src/pbkdf2_cast_vector.rs` with `scripts/ml_kem_ml_dsa_pbkdf_cast_extract.py` | both | Comment changes, made in the generator, which `scripts/check-cast-vectors.py` compares byte for byte. |
| `crates/oxicrypt-tls-kdf/src/` | `lib.rs` | Its expand loop calls `hkdf_expand_internal`; its `PrfHmac` doc examples and test stand-in lose `KDF_SERVICE`; every comment in it is read. |
| `crates/oxicrypt-ffi/src/` | `lib.rs`, `kdf.rs` (new), `abi_tests.rs`, `error.rs`, `rbg.rs` | The six existing HKDF functions and their contracts; the fifteen new bodies; `zero_out`; the deprecation test; the `OutputTooLong` comment; the `no_raw_output_copies` allowance lists. |
| `crates/oxicrypt-ffi/` | `abi/v4.txt`, `include/oxicrypt.h` (generated) | Fifteen appended lines; the new declarations and contracts. |
| `crates/oxicrypt-ffi/tests/c-integration/` | `test_kdf_codes.c`, `test_kdf_bounds.c`, `test_hkdf_legacy_codes.c` (new), `kdf_boundary_vectors.h` (generated), `Makefile` | The C criteria; the three new tests join `TESTS`. |
| `oxicrypt/src/` | `lib.rs`, `ops.rs`, `secret.rs`, `sys.rs`, `sys_inventory.rs`, `tests.rs` | The seventeen methods, two PRK types and four constants; the declarations and inventory of 358 functions. |
| `oxicrypt/` | `examples/quickstart.rs`, `tests/inventory.rs`, `tests/operational.rs`, `tests/bounds.rs`, `tests/pins.rs` | `hkdf_sha384` in the quickstart; the export counts (`HEADER_OXI_FUNCTIONS` 342 to 357); the tests `Cnsa2` refuses run in an `Unrestricted` child. |
| `acvp-harness/` | `src/handlers/caps.rs`, `kda_hkdf.rs`, `tls13_kdf.rs`, `pbkdf2.rs`, `tests/handler_prompt_shapes.rs`, `tests/round_trip.rs`; `tests/gen_pbkdf2_slice.rs` removed | Capabilities, the one-call HKDF, the module's extract, the replaced slice. |
| `vendor/nist/` | `acvp-server/gen-val/json-files/PBKDF-1.0/kat-slice.json`, `MANIFEST.toml` | The independent slice and its manifest row. |
| `scripts/` | `gen-kdf-vectors.py` (new), `check-lama-coverage.ts` | The vectors; `prk` leaves `GUARDED_EXTRA`, the two deprecated functions join `SERVICE_GATED`, and `GUARDED_COUNT` goes from 160 to 163, the only place the number is written (in `oxicrypt-kdf` the sweep finds 12 guarded functions today and 15 after: `Hkdf::derive` replaces `Hkdf::prk`, and the two deprecated functions and `hkdf_expand_internal` are added). |
| `tools/` | `doc-guard/src/lib.rs`, `quickstarts/examples/key_derivation.rs`, `acvp-gen/generate.py` | The new doc-guard tests and `GUARDED` list; the one-call quickstart; the SHA-1 comment. |
| `crates/oxicrypt-test-vectors/src/` | `generated.rs` | The SHA-1 comment. |
| `docs/llm-api-manifest/` | `llm-api.yaml`, `coverage-baseline.txt` | Entries for the new and changed items: the four SHA-256 and SHA-384 extract and expand functions name their TLS 1.3 service and restriction; the SHA-512 pair and the two deprecated Rust functions are marked deprecated; `hkdf_expand_internal` needs none, as an `*_internal` function that calls no service gate. The baseline's `HkdfSha1` and `hkdf_self_test_sha1` lines go. |
| `docs/` | `api.md`, `usage.md`, `integration.md`, `c-api-design.md`, `design/rust-bindings.md`, `cavp-mapping/kdf.md`, `cavp-mapping/README.md` | The interface as built. `integration.md`'s key-derivation paragraph names `oxi_hkdf_<hash>`, the sentence after its profile table names `oxi_hkdf_<hash>_extract` and `_expand` among the TLS key derivation functions refused under profiles 1, 2 and 3, and its "HKDF with SHA-384 or SHA-512" rows describe the one-call functions. |
| repository root | `README.md`, `lama.yaml`, `ROADMAP.md`, `ISA.md`, `CHANGELOG.md` | Coverage text; the quickstart copy; the export count; the criteria; the changelog lines, the deprecated pair among the functions removed at ABI 5. |

### Comments in touched files

Every comment in every file this work changes, `crates/oxicrypt-tls-kdf/src/` included, meets the repository's comment rules (`AGENTS.md`, **Comments** and the code-comments step of **Documentation sync**), not only the comments on changed lines. The review is bounded: one reading of every changed file by a reader who did not write the change, one pass that fixes what it reports, then one second reading of only the files that had findings, and then the review stops. What the second reading reports is fixed or recorded with a reason in `ISA.md` `## Decisions`.

### Changes that bring the existing functions into line

The functions below make the checks the new functions make. Each list gives the full refusal order; "untouched" means the output is as the caller passed it, "zeroized" that it holds zeros for its full length. No signature of a C function changes, no successful output changes, and `OXI_ABI_VERSION` stays 4.

**`oxicrypt-kdf`.**

- `Hkdf::extract`: 1 not operational, `NotOperational`; 2 profile, `AlgorithmRestricted`; 3 `ikm` empty, `KdfError::Module(Error::InvalidInput)` (new); then a PRF failure or a failed re-check, its error. Rows 1 to 3 leave `prk_out` untouched; the last zeroizes it.
- `Hkdf::expand`: 1 `NotOperational`; 2 `AlgorithmRestricted`; 3 `okm` empty, `InvalidInput` (new; today `Ok(())`); 4 `okm` longer than 255 × `L`, `KdfError::OutputTooLong`; then a PRF failure or a failed re-check. Rows 1 to 4 leave `okm` untouched; the last zeroizes it.
- `hkdf_expand_internal`: 1 `require_self_test_started` refuses, `NotOperational`; 2 `okm` empty, `InvalidInput` (new); 3 longer than 255 × `L`, `OutputTooLong`; then a PRF failure zeroizes `okm`. It keeps no profile check and no re-check of its own (Rulings).

**C library.** Every function below makes, in this order: the span check of each pointer in parameter order, the output included; disjointness of the output from each input; `admit`, giving `NotOperational = 1` or `AlgorithmRestricted = 6`; its input checks; its output-length check; and only then stages or derives. Every refusal leaves the output untouched and allocates nothing. A failure of the derivation, or of the state re-check in `write_out`, zeroizes the output through `zero_out` or `staged_output` and returns its code.

- `oxi_hkdf_sha256_extract`, `oxi_hkdf_sha384_extract`, `oxi_hkdf_sha512_extract`: spans of `salt_ptr`, `ikm_ptr` and `prk_out` (`H` bytes), new for the address-overflow case and for `prk_out`, which is today NULL-checked only; disjointness of `prk_out` from the salt and the input keying material, `InvalidInput = 5` (new); `admit`; `ikm_len` 0, `InvalidInput = 5` (new, checked here and not left to the Rust function, so that it leaves `prk_out` untouched); derivation into the module's zeroizing buffer, copied through `write_out`.
- `oxi_hkdf_sha256_expand`, `oxi_hkdf_sha384_expand`, `oxi_hkdf_sha512_expand`: spans of `prk_ptr` (`H` bytes), `info_ptr` and `okm_out` (new for the address-overflow case); disjointness of `okm_out` from the PRK and `info`, `InvalidInput = 5` (new); `admit`; `okm_len` 0, `InvalidInput = 5` (new; today `0`, with a NULL `okm_out` allowed); `okm_len` above 255 × `H`, `OutputTooLong = 12`; staging with a cap of 255 × `H` + 1.
- The header contract of each of these six functions lists every code in this order and states that every refusal leaves the output untouched.

**The deprecated SHA-512 extract and expand.** The module has one mode of operation and no non-approved mode: `AlgorithmProfile` in `crates/oxicrypt-module/src/lib.rs` has four variants, `Unrestricted`, `Cnsa2`, `Cnsa1` and `Migration`, each a restriction of the approved services, and `Unrestricted` is documented as "All FIPS-approved algorithms are available". There is no mode in which a non-approved service may run, so the pair runs in none. Their symbols and signatures stay until the ABI 5 cutover.

- `hkdf_sha512_extract_deprecated` and `hkdf_sha512_expand_deprecated`: 1 not operational, `KdfError::Module(Error::NotOperational { current })`; 2 otherwise, under every profile, `KdfError::Module(Error::AlgorithmRestricted { service: Service::HkdfSha512 })`. Both leave the output untouched. They call no PRF and no body.
- `oxi_hkdf_sha512_extract` and `oxi_hkdf_sha512_expand`: 1 the span check of each pointer, `NullPointer = 10` or `InvalidInput = 5`; 2 disjointness, `InvalidInput = 5`; 3 not operational, `NotOperational = 1`; 4 otherwise, under every profile, `AlgorithmRestricted = 6`. Every result leaves the output untouched and allocates nothing. Their input and length checks are never reached.
- Their header contracts state that they derive nothing and return 6 under every profile. `CHANGELOG.md` states the change as breaking.

**`oxicrypt-kdf` documentation.** The rustdoc of `Pbkdf2` and of `Pbkdf2::derive` states that keys derived from passwords are for storage applications only (IG D.N).

**`oxicrypt` crate.** Each method inherits the codes of the C function it calls, mapped as today: `hkdf_sha256_extract` and `hkdf_sha384_extract` return `Error::InvalidInput` for an empty `ikm`; `hkdf_sha256_expand` and `hkdf_sha384_expand` return `Error::InvalidInput` for a `len` of 0. Their rustdoc sentence "A `len` of 0 returns an empty output" goes. The length checks each method makes before calling are unchanged. No C function in the Review scope lacks a Rust counterpart except the deprecated `oxi_hkdf_sha512_extract` and `oxi_hkdf_sha512_expand` (Rulings).

## Inputs and numbers

Where the Rust crate and the C library differ, both are given. The Rust crate allocates nothing, so it keeps the maximums the standards set. The C library and the `oxicrypt` crate allocate a buffer of the requested length, so they stop the twelve PBKDF2 and KBKDF functions at 16,320 bytes, the largest output their HKDF functions already stage (255 × 64).

| Number | Value | Derivation |
|---|---|---|
| PBKDF2 output, minimum | 14 bytes | SP 800-132 §5: "The kLen value shall be at least 112 bits in length." 112 bits is 14 bytes. |
| PBKDF2 output, maximum | Rust: (2^32 − 1) × `L` bytes. C and `oxicrypt`: 16,320 bytes | Rust: SP 800-132 §5.3, the error condition on kLen. C: the staging bound above; ACVP tests to 4,096 bits (512 bytes). |
| PBKDF2 salt, minimum | 16 bytes | SP 800-132 §5.1: "The length of the randomly-generated portion of the salt shall be at least 128 bits." Code cannot see which part is random, so the whole salt is held to 128 bits, and the Security Policy states the RBG requirement as an operator rule. |
| PBKDF2 iteration count, minimum | 1,000 at the public function; 1 at `derive_internal` | SP 800-132 §5.2: "A minimum iteration count of 1,000 is recommended." The module enforces it, so no caller can use a lower count. The CAST uses 398 through `derive_internal` (IG 10.3.A item 8). Zero is refused everywhere. |
| PBKDF2 iteration count, maximum | 2^32 − 1 | The type, `u32` in Rust and `uint32_t` in C. |
| PBKDF2 password, minimum | 10 bytes | SP 800-132 Appendix A.1: "Passwords shorter than 10 characters are usually considered to be weak." IG D.N: "The decision on the minimum length of a password used for key derivation is the vendor’s, but the vendor shall at a minimum informally justify the decision." |
| PBKDF2 password, maximum | none in Rust; `isize::MAX` bytes in C | HMAC accepts a key of any length (FIPS 198-1 §4). The C limit is the largest range one object can span. |
| Guessing bound for the minimum password | 94^−10 ≈ 1.9 × 10^−20 per guess, about 2^−65.5 | For a password of exactly 10 characters, each drawn uniformly at random from the 94 printable ASCII characters other than space: 94^10 ≈ 5.39 × 10^19, and log2(94^10) = 10 × 6.555 ≈ 65.5. Each guess costs at least 1,000 HMAC computations per output block. The bound holds only for randomly chosen passwords; the Security Policy says so and makes random choice an operator rule (IG D.N: the probability "shall take into account not only the length of the password/passphrase, but also the difficulty of guessing it"). |
| KBKDF key-derivation key, minimum | 14 bytes | SP 800-131A Rev. 2 §8: "The length of the key-derivation key shall be at least 112 bits." |
| KBKDF feedback IV | exactly `L` bytes | SP 800-108 Rev. 1 §4: "The length for each data field and their order shall be defined unambiguously." With the IV fixed at `L`, the label starts at byte `L` of the first PRF input. Empty and every other length are refused. |
| KBKDF label | any length, no `0x00` byte | SP 800-108 Rev. 1 §6.4: "The encoding method shall be designed for unambiguous conversion of the combined input information to a unique bit string." With no `0x00` in the label, the first `0x00` of the fixed data ends the label and its last four bytes are `[L]_32`, so the context is what lies between: the encoding is one-to-one. Without the rule, label `61` with context `62 00 63` and label `61 00 62` with context `63` give the same fixed data. An empty label and an empty context are allowed (SP 800-108 Rev. 1 §4: "One or more of these fixed input data fields may be omitted"). |
| KBKDF context | any length and bytes | The two rules above make the encoding one-to-one without restricting the context. |
| KBKDF output | Rust: 1 to 536,870,911 bytes. C and `oxicrypt`: 1 to 16,320 bytes | Rust: `[L]_32` holds the output length in bits, ⌊(2^32 − 1) / 8⌋ = 536,870,911, and the counter then needs at most ⌈536,870,911 / 20⌉ < 2^32 − 1 iterations. C: the staging bound above; ACVP tests 8 to 4,096 bits. An empty output derives no key and is refused. |
| HKDF one-call output | 1 to 255 × `L` bytes, in every interface | RFC 5869 §2.3. An empty output derives no key and is refused. 255 × 64 = 16,320. |
| HKDF one-call input keying material | at least 1 byte | An empty input is not the output of any key establishment. |
| HKDF salt | any length, empty allowed | SP 800-56C Rev. 2 §5.1: with HMAC "the length of the byte string salt can be as large as allowed for any string used as input to hash. However, if the bit length of salt is greater than the bit length specified for a single input block for hash, then the value of salt is replaced by hash(salt) as part of the HMAC computation." The module accepts a salt longer than one input block under that sentence. The note to Table 4 in §5.2 reads "no greater than the length of a single input block" and calls that freedom "somewhat illusory" because HMAC converts the salt; the module follows §5.1. An empty salt is the default salt (RFC 5869 §2.2). |
| HKDF-Expand output | 1 to 255 × `L` bytes, in every interface and in `hkdf_expand_internal` | RFC 5869 §2.3 for the maximum; SP 800-56C Rev. 2 §5.1 makes `L` a positive integer, so an empty request is refused with `InvalidInput`. |
| HKDF-Extract input keying material | at least 1 byte, in every interface | SP 800-56C Rev. 2 §5.1: the input is the shared secret `Z`. RFC 8446 §7.1 never passes an empty one. |
| C functions whose refusal order changes | 6 | The 6 existing HKDF extract and expand functions. |
| C staging caps | HKDF 255 × `H` + 1; PBKDF2 and KBKDF 16,321 | One byte over each function's maximum. The length check precedes staging, so no request above the maximum reaches the allocation. |
| Exported C functions | 358 (357 `oxi_*` and `lama_manifest`) | 343 + 15. |
| Service identifiers | 282 | 265 − 4 + 21. |
| `Cnsa1` admitted set | 33, from 34 | `KbkdfCmacAes256` retired. |
| `Cnsa2` admitted set, apart from LMS | 31, from 32 | `KbkdfCmacAes256` retired. |
| `oxicrypt_kdf::KATS` | 44 | 45 − 1 (HKDF-SHA-1). |
| `oxicrypt` public methods added | 17 | 15 derivations + 2 (SHA-256 extract and expand). |
| `oxicrypt-kdf` public functions | 59 | 9 service and deprecated functions, `hkdf_expand_internal`, 5 hidden KBKDF functions and 44 self-tests, as listed under **Rust interface of `oxicrypt-kdf`**. |
| Guarded functions in the coverage sweep | 163 | 160 + 3: in `oxicrypt-kdf`, 12 today and 15 after. |
| HKDF-Expand loops in `oxicrypt-kdf` and `oxicrypt-tls-kdf` | 1 | 2 today, one per crate. |

## States

The functions keep no state between calls. The module is in one of five states, and the profile is fixed at initialisation.

| Module state | Profile | Gated function | Hidden or crate-private function |
|---|---|---|---|
| `PowerOff` (before initialisation) | none yet | refuses, not operational | refuses, not operational |
| `SelfTest`, on the thread running the self-tests | any | refuses, not operational | runs |
| `SelfTest`, on any other thread | any | refuses, not operational | refuses, not operational |
| `Operational` | admits the identifier | runs | runs |
| `Operational` | does not admit the identifier | refuses, algorithm restricted | runs |
| `Error` | any | refuses, not operational | refuses, not operational |
| `IntegrityUnverified` | any | refuses, not operational | refuses, not operational |
| leaves `Operational` during the derivation or before the output is released | any | fails, not operational; output holds zeros | same, with `require_self_test_started` as the re-check |

The last row holds in Rust and in all 21 C functions of this crate, the six existing ones included. `Error` and `IntegrityUnverified` are terminal for the process. Nothing is kept between calls or processes. A clock, the network and a caller abandoning a derivation do not affect these functions: each call is a function of its inputs and the module state. A caller that drops its output buffer owns zeroizing it.

The functions **Changes that bring the existing functions into line** names follow the same rows, with these results. "Untouched" and "zeroized" are as defined there.

| Function | `PowerOff`, `Error`, `IntegrityUnverified`, or `SelfTest` off the self-test thread | `Operational`, profile refuses | Leaves `Operational` during the derivation or before release |
|---|---|---|---|
| `Hkdf::extract`, `Hkdf::expand` | `NotOperational`, first after nothing; output untouched | `AlgorithmRestricted`, second; untouched | `NotOperational`; zeroized |
| the two deprecated SHA-512 functions, Rust and C | `NotOperational`, after the C pointer checks; untouched | `AlgorithmRestricted`, under every profile including `Unrestricted`; untouched | cannot happen: they derive nothing |
| `hkdf_expand_internal` | `NotOperational`, first; untouched | runs (no profile check) | no re-check of its own; its caller's re-check zeroizes |
| the six `oxi_hkdf_sha*_extract` and `_expand` | `NotOperational = 1`, after the span and disjointness checks; untouched | `AlgorithmRestricted = 6`, next; untouched | `NotOperational = 1`; zeroized |

## Failure paths

In every table the first check that fails decides the result, and every row before the derivation leaves the output as the caller passed it.

### `oxicrypt-kdf`

`Pbkdf2::derive`:

| # | Condition | Result |
|---|---|---|
| 1 | Module not operational | `KdfError::Module(Error::NotOperational { current })` |
| 2 | Profile does not admit the identifier | `KdfError::Module(Error::AlgorithmRestricted { service })` |
| 3 | `password` shorter than 10 bytes | `KdfError::Module(Error::InvalidInput)` |
| 4 | `salt` shorter than 16 bytes | `KdfError::Module(Error::InvalidInput)` |
| 5 | `iterations` below 1,000 | `KdfError::Module(Error::InvalidInput)` |
| 6 | `out` shorter than 14 bytes, empty included | `KdfError::Module(Error::InvalidInput)` |
| 7 | `out` longer than (2^32 − 1) × `L` bytes | `KdfError::OutputTooLong` |
| 8 | The PRF fails during the derivation | its error; `out` holds zeros |
| 9 | The state re-check fails | `KdfError::Module(Error::NotOperational { current })`; `out` holds zeros |

The three SP 800-108 `derive` functions:

| # | Condition | Result |
|---|---|---|
| 1 | Module not operational | `KdfError::Module(Error::NotOperational { current })` |
| 2 | Profile does not admit the identifier | `KdfError::Module(Error::AlgorithmRestricted { service })` |
| 3 | `key` shorter than 14 bytes | `KdfError::Module(Error::InvalidInput)` |
| 4 | Feedback only: `iv` not exactly `L` bytes, empty included | `KdfError::Module(Error::InvalidInput)` |
| 5 | `label` contains a `0x00` byte | `KdfError::Module(Error::InvalidInput)` |
| 6 | `out` is empty | `KdfError::Module(Error::InvalidInput)` |
| 7 | `out` longer than 536,870,911 bytes | `KdfError::OutputTooLong` |
| 8 | The PRF fails during the derivation | its error; `out` holds zeros |
| 9 | The state re-check fails | `KdfError::Module(Error::NotOperational { current })`; `out` holds zeros |

The hidden fixed-data and counter functions make none of rows 2 to 6: they take fixed data already assembled, which is how every published vector is supplied.

`Hkdf::derive`:

| # | Condition | Result |
|---|---|---|
| 1 | Module not operational | `KdfError::Module(Error::NotOperational { current })` |
| 2 | Profile does not admit the identifier | `KdfError::Module(Error::AlgorithmRestricted { service })` |
| 3 | `ikm` is empty | `KdfError::Module(Error::InvalidInput)` |
| 4 | `okm` is empty | `KdfError::Module(Error::InvalidInput)` |
| 5 | `okm` longer than 255 × `L` bytes | `KdfError::OutputTooLong` |
| 6 | The PRF fails | its error; `okm` holds zeros |
| 7 | The state re-check fails | `KdfError::Module(Error::NotOperational { current })`; `okm` holds zeros |

For `Hkdf::extract` and `Hkdf::expand`, row 2 carries `Tls13KdfSha256` or `Tls13KdfSha384`. The deprecated functions return row 1 or `AlgorithmRestricted` carrying `HkdfSha512`, under every profile, and nothing else. `Hkdf::extract`: rows 1, 2 and 3, then a PRF failure or a failed re-check, each leaving `prk_out` zeroized. `Hkdf::expand`: rows 1 and 2, then an empty `okm` gives `InvalidInput` and an `okm` longer than 255 × `L` gives `OutputTooLong`, each leaving `okm` untouched, then a PRF failure or a failed re-check, each leaving `okm` zeroized.

Every error reuses an existing variant. `InvalidInput` is accurate for an input outside the approved domain and is what the crate already returns for a counter width it does not support; a new variant would change the exhaustive `KdfError` mapping in `oxicrypt-ffi` without giving any caller a different way to recover. No input makes any function of this crate panic.

### The fifteen new C functions

| # | Condition | Result |
|---|---|---|
| 1 | Each pointer, in parameter order: NULL with a non-zero length gives `NullPointer = 10`; a range past the top of the address space or a length above `isize::MAX` gives `InvalidInput = 5` | as stated |
| 2 | The output shares a byte with an input | `InvalidInput = 5` |
| 3 | Module not operational | `NotOperational = 1` |
| 4 | Profile does not admit the service | `AlgorithmRestricted = 6` |
| 5 | The function's input checks, in the order of its Rust table: PBKDF2 rows 3 to 6; KBKDF rows 3 to 6, row 4 for feedback only with `iv_len` compared with `H`; HKDF rows 3 and 4 | `InvalidInput = 5` |
| 6 | Output longer than the function's maximum: 255 × `H` for HKDF, 16,320 bytes for PBKDF2 and KBKDF | `OutputTooLong = 12` |
| 7 | The derivation fails, or the module leaves `Operational` before the output is copied | `NotOperational = 1` for the second, the mapped code for the first; the output holds zeros for its full length |

Rows 1 to 6 leave the output buffer untouched and allocate nothing. A NULL pointer with length 0 is an empty input and passes row 1; a NULL `salt` with length 0 for HKDF means the default salt. A request that passes rows 1 to 6 stages at most 16,320 bytes; an allocator that cannot supply them aborts the process before the output is written, as for every staged function.

### The six existing HKDF C functions

| # | Condition | Extract | Expand |
|---|---|---|---|
| 1 | Span of each pointer, in parameter order, the output included | `NullPointer = 10` or `InvalidInput = 5`; untouched | the same |
| 2 | The output shares a byte with an input | `InvalidInput = 5`; untouched | the same |
| 3 | Module not operational | `NotOperational = 1`; untouched | the same |
| 4 | Profile does not admit the service | `AlgorithmRestricted = 6`; untouched | the same |
| 5 | Extract: `ikm_len` is 0. Expand: `okm_len` is 0 | `InvalidInput = 5`; untouched | `InvalidInput = 5`; untouched |
| 6 | Expand: `okm_len` above 255 × `H` | n/a | `OutputTooLong = 12`; untouched |
| 7 | The derivation fails, or the module leaves `Operational` before the copy | the mapped code or `NotOperational = 1`; `prk_out` zeroized | the same; `okm_out` zeroized |

Rows 1 to 6 allocate nothing. New against today: the address-overflow case of row 1 and the span of the output, row 2, row 5 (expand returns `0` today for an `okm_len` of 0), and the zeroized output on row 7 for extract (expand already zeroizes there through `staged_output`). The profile change is under **The six existing HKDF C functions, profiles**.

### The six existing HKDF C functions, profiles

New against today is `AlgorithmRestricted = 6` from the SHA-384 pair under `Cnsa1`, `Cnsa2` and `Migration`, where the profile check is now made against `Tls13KdfSha384`. The SHA-256 pair checks `Tls13KdfSha256` and changes no admission. The SHA-512 pair returns `AlgorithmRestricted = 6` under every profile (**The deprecated SHA-512 extract and expand**).

### The `oxicrypt` crate

| Condition | Result |
|---|---|
| `len` above 255 × `H` (HKDF and HKDF-Expand) or above 16,320 (PBKDF2 and KBKDF) | `Error::OutputTooLong`, before anything is allocated or called |
| Any refusal by the library | the crate's `Error` for the code: `NotOperational`, `AlgorithmRestricted`, `InvalidInput`, `OutputTooLong` |
| `hkdf_sha256_extract` or `hkdf_sha384_extract` with an empty `ikm`; `hkdf_sha256_expand` or `hkdf_sha384_expand` with a `len` of 0 | `Error::InvalidInput`, from the library's code 5 |

On any error no secret type is returned.

## Platform behaviour relied on

| Behaviour | Confirmed by |
|---|---|
| ACVP `PBKDF` 1.0 offers `keyLen` 112 to 4,096 bits, `saltLen` 128 to 4,096 bits, `passwordLen` 8 to 128 characters, `iterationCount` 1 to 10,000,000, and all eleven hashes | the ACVP PBKDF specification, Table 2 and §7.3.1 |
| ACVP `KDF` 1.0 tests feedback and double pipeline with `fixedDataOrder` `"none"` and `counterLength` 0, and has `supportsEmptyIv` and `requiresEmptyIv` | the ACVP KBKDF specification, Table 4 and its notes 1 to 3 |
| ACVP KDA HKDF lists SHA-1 as a valid hash | the ACVP KDA HKDF specification, §7.3.2 |
| ACVP `TLS-v1.3 / KDF / RFC8446` covers SHA2-256 and SHA2-384, and IG 2.4.B item 7 names it as the TLS 1.3 KDF component | the ACVP TLS 1.3 KDF specification; IG 2.4.B |
| Every NIST feedback vector held has an IV of exactly `L` bytes: 20, 28, 32, 48, 64, 28, 32, 28, 32, 48 and 64 for the eleven hashes in table order | `KDF-1.0/kat-slice.json`, read |
| No PBKDF2 case held in the repository meets all the new minimums: the NIST CAST case (password 53 characters, salt 224 bits, key 240 bits) has 398 iterations, and the 30 cases of `PBKDF-1.0/kat-slice.json`, which the module computed itself, have 1 to 10 iterations and salts of 4 to 16 bytes | read from the two files |
| Python's `hashlib.pbkdf2_hmac` computes PBKDF2 over all eleven hashes and reproduces the NIST CAST answer and RFC 6070's two-iteration SHA-1 answer | run on the build host, Python 3.14 |
| Every vendored SP 800-108 vector has a key-derivation key of 160 bits or more, and none goes through a public `derive`: each is supplied as pre-built fixed data to the hidden fixed-data functions | `KDF-1.0/kat-slice.json` and `counter-multiblock-slice.json`; the call sites of the three `derive` functions are the crate's unit tests |
| No test or vector in the repository passes a label containing a `0x00` byte to a public `derive`: every unit test uses the label `oxicrypt KBKDF counter` | the call sites, read |
| `core::ptr::write_bytes` is an ordinary store the compiler may remove when the memory is not read again; `oxicrypt_zeroize::zeroize` uses volatile stores and a fence | the Rust reference for `write_bytes`; `crates/oxicrypt-zeroize/src/lib.rs` |
| A trait with a private supertrait cannot be implemented outside its crate | Rust's privacy rules (compiler error `E0277`), as the TLS crate's `compile_fail` tests show |
| A line appended to `abi/v4.txt` does not change the ABI number | the rule in that file, enforced by `src/abi_tests.rs` |
| `span` in `src/aes.rs` refuses a range that runs past the top of the address space; `slice_from_raw` in `src/lib.rs`, which the six HKDF functions use today, refuses NULL with a length and a length above `isize::MAX` only, and their outputs get a NULL check only | the two functions, read |
| The ACVP TLS 1.3 handler passes HKDF-Extract an input keying material of at least 32 bytes | the 30 vendored cases of `TLS-v1.3-KDF-RFC8446/kat-slice.json` and `acvp-harness/src/handlers/tls13_kdf.rs`, read: the `psk` or `dhe` field is 32 to 48 bytes, or `L` zero bytes in its place |
| HMAC pads a key shorter than the block with zeros, so a `None` salt, an empty salt and `L` zero bytes give the same PRK | FIPS 198-1 §4. The test `hkdf_empty_salt_is_none_equivalent_to_zero_salt` names the removed SHA-1 alias and compares two of the three; a three-way comparison over the ten HKDF hashes replaces it |

## Parity with the existing surface

Read against the surface this document specifies, as built on the feature branch before the changes under **Changes that bring the existing functions into line**. The columns: 1 span check of every pointer, the output included; 2 disjointness; 3 the approved-service gate, state then profile; 4 the gate and every refusal before any allocation or derivation; 5 the input bounds this document states; 6 the secret input refused when empty or below its minimum; 7 an empty output refused; 8 the output maximum checked before any allocation (C, `oxicrypt`) or derivation (Rust); 9 an over-long output reported as `OutputTooLong`; 10 every refusal leaves the output as passed; 11 staging through `staged_output` with a cap of the maximum plus one; 12 the state re-check before release; 13 the output zeroized on every failure after a write; 14 intermediates in `Zeroizing` or zeroized; 15 no secret returned by value; 16 the documented error order matches the code; 17 the Rust counterpart in the `oxicrypt` crate, for functions a C caller can reach; 18 a success return indicates only an approved service (IG 2.4.A, IG 2.4.C). A function's `oxicrypt` method inherits columns 3, 6, 12 and 13 from the C function it calls; column 10 is n/a there because the `Okm` it would return is dropped, zeroizing, on any error.

| Function | 1 Span | 2 Disjoint | 3 Gate order | 4 Gate first | 5 Bounds | 6 Secret min | 7 Empty out | 8 Max first | 9 Too-long code | 10 Refusal untouched | 11 Staging | 12 Re-check | 13 Zeroize on failure | 14 Intermediates | 15 No secret by value | 16 Error order | 17 Rust counterpart | 18 Approved indicator | Disposition |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `Hkdf::derive` | n/a | n/a | Y | Y | Y | Y | Y | Y | Y | Y | n/a | Y | Y | Y | Y | Y | n/a | Y | consistent |
| `Hkdf::extract` (SHA-256, SHA-384) | n/a | n/a | Y | Y | n/a | N | n/a | n/a | n/a | Y | n/a | Y | Y | Y | Y | Y | n/a | Y | in scope: ISC-359 |
| `Hkdf::expand` (SHA-256, SHA-384) | n/a | n/a | Y | Y | Y | n/a | N | Y | Y | Y | n/a | Y | Y | Y | Y | Y | n/a | Y | in scope: ISC-364 |
| `hkdf_sha512_extract_deprecated` | n/a | n/a | Y | Y | n/a | N | n/a | n/a | n/a | Y | n/a | Y | Y | Y | Y | Y | n/a | N | in scope: ISC-365, which refuses every call |
| `hkdf_sha512_expand_deprecated` | n/a | n/a | Y | Y | Y | n/a | N | Y | Y | Y | n/a | Y | Y | Y | Y | Y | n/a | N | in scope: ISC-365, which refuses every call |
| `hkdf_expand_internal` | n/a | n/a | N | Y | Y | n/a | N | Y | Y | Y | n/a | N | Y | Y | Y | Y | n/a | N | out of scope: the profile check (column 3), its own re-check (column 12) and the indicator (column 18), by ruling; the empty output (column 7) is in scope under ISC-364 |
| `Sp800_108Counter::derive`, `Sp800_108Feedback::derive`, `Sp800_108DoublePipeline::derive` | n/a | n/a | Y | Y | Y | Y | Y | Y | Y | Y | n/a | Y | Y | Y | Y | Y | n/a | Y | consistent |
| `derive_with_fixed_data_internal` (three modes), `derive_with_counter_internal` (feedback, double pipeline) | n/a | n/a | N | Y | n/a | N | N | Y | Y | N | n/a | Y | Y | Y | Y | Y | n/a | N | out of scope: hidden ACVP and self-test entry points, by ruling (issue #315) |
| `Pbkdf2::derive` | n/a | n/a | Y | Y | Y | Y | Y | Y | Y | Y | n/a | Y | Y | Y | Y | Y | n/a | Y | consistent; its rustdoc gains the storage-only statement under ISC-368 |
| `hkdf_self_test_<hash>`, `kbkdf_counter_self_test_<hash>`, `kbkdf_feedback_self_test_<hash>`, `kbkdf_dp_self_test_<hash>`, `pbkdf2_self_test_sha224` | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | Y | Y | n/a | n/a | consistent: fixed-vector self-tests with no caller input or output |
| `PrfHmac`, `HkdfPrf`, `HkdfTls13Prf`, `KbkdfPrf`, `Pbkdf2Prf`, `KdfError`, the type aliases, `KATS` | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | consistent: types and constants; `PrfHmac`'s return by value is issue #314 |
| `Hkdf::from_prk`, `Hkdf::prk`, `hkdf_self_test_sha1` | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | removed by this document |
| `oxi_hkdf_sha256`, `oxi_hkdf_sha384`, `oxi_hkdf_sha512` | Y | Y | Y | Y | Y | Y | Y | Y | Y | Y | Y | Y | Y | Y | n/a | Y | Y | Y | consistent |
| `oxi_pbkdf2_hmac_sha256`, `oxi_pbkdf2_hmac_sha384`, `oxi_pbkdf2_hmac_sha512` | Y | Y | Y | Y | Y | Y | Y | Y | Y | Y | Y | Y | Y | Y | n/a | Y | Y | Y | consistent |
| `oxi_kbkdf_counter_hmac_sha256`, `oxi_kbkdf_counter_hmac_sha384`, `oxi_kbkdf_counter_hmac_sha512`, `oxi_kbkdf_feedback_hmac_sha256`, `oxi_kbkdf_feedback_hmac_sha384`, `oxi_kbkdf_feedback_hmac_sha512`, `oxi_kbkdf_double_pipeline_hmac_sha256`, `oxi_kbkdf_double_pipeline_hmac_sha384`, `oxi_kbkdf_double_pipeline_hmac_sha512` | Y | Y | Y | Y | Y | Y | Y | Y | Y | Y | Y | Y | Y | Y | n/a | Y | Y | Y | consistent |
| `oxi_hkdf_sha256_extract`, `oxi_hkdf_sha384_extract` | N | N | Y | Y | n/a | N | n/a | n/a | n/a | Y | N | Y | Y | Y | n/a | Y | Y | Y | out of scope: staging (column 11) only, by ruling; columns 1, 2 and 6 are in scope under ISC-358 and ISC-359 |
| `oxi_hkdf_sha256_expand`, `oxi_hkdf_sha384_expand` | N | N | Y | Y | Y | n/a | N | Y | Y | Y | Y | Y | Y | Y | n/a | Y | Y | Y | in scope: ISC-358, ISC-364 |
| `oxi_hkdf_sha512_extract` (deprecated) | N | N | Y | Y | n/a | N | n/a | n/a | n/a | Y | N | Y | Y | Y | n/a | Y | N | N | out of scope: staging (column 11) and the Rust counterpart (column 17), deferred to the ABI 5 cutover by ruling; columns 1, 2 and 18 are in scope under ISC-358 and ISC-365, which also makes column 6 moot |
| `oxi_hkdf_sha512_expand` (deprecated) | N | N | Y | Y | Y | n/a | N | Y | Y | Y | Y | Y | Y | Y | n/a | Y | N | N | out of scope: the Rust counterpart (column 17), deferred to the ABI 5 cutover by ruling; columns 1, 2 and 18 are in scope under ISC-358 and ISC-365, which also makes column 7 moot |
| `Module::hkdf_sha256`, `Module::hkdf_sha384`, `Module::hkdf_sha512` | n/a | n/a | Y | Y | Y | Y | Y | Y | Y | n/a | n/a | Y | Y | Y | Y | Y | n/a | Y | consistent |
| `Module::pbkdf2_hmac_sha256`, `Module::pbkdf2_hmac_sha384`, `Module::pbkdf2_hmac_sha512` | n/a | n/a | Y | Y | Y | Y | Y | Y | Y | n/a | n/a | Y | Y | Y | Y | Y | n/a | Y | consistent |
| `Module::kbkdf_counter_hmac_sha256`, `Module::kbkdf_counter_hmac_sha384`, `Module::kbkdf_counter_hmac_sha512`, `Module::kbkdf_feedback_hmac_sha256`, `Module::kbkdf_feedback_hmac_sha384`, `Module::kbkdf_feedback_hmac_sha512`, `Module::kbkdf_double_pipeline_hmac_sha256`, `Module::kbkdf_double_pipeline_hmac_sha384`, `Module::kbkdf_double_pipeline_hmac_sha512` | n/a | n/a | Y | Y | Y | Y | Y | Y | Y | n/a | n/a | Y | Y | Y | Y | Y | n/a | Y | consistent |
| `Module::hkdf_sha256_extract`, `Module::hkdf_sha384_extract` | n/a | n/a | Y | Y | n/a | N | n/a | n/a | n/a | n/a | n/a | Y | Y | Y | Y | Y | n/a | Y | in scope: ISC-359 |
| `Module::hkdf_sha256_expand`, `Module::hkdf_sha384_expand` | n/a | n/a | Y | Y | Y | n/a | N | Y | Y | n/a | n/a | Y | Y | Y | Y | Y | n/a | Y | in scope: ISC-364 |

## Security Policy

The policy is kept outside this repository and changes in step. Each statement names the IG clause it answers.

Services and indicator:

- IG 2.4.C and C.B: one approved-service row per KDF identifier, 32 rows, naming the Rust entry point and, for SHA-256, SHA-384 and SHA-512, the C function. The SP 800-108 row names HMAC and not CMAC. The rows of HKDF over SHA-1 and of the CMAC KBKDF are gone. The profile column matches the gates above. The policy states that neither CNSA profile admits PBKDF2, and the PBKDF2 identifiers enforce it.
- IG 2.4.B item 7: HKDF-Extract and HKDF-Expand over SHA-256 and SHA-384, in Rust and C, are part of the TLS 1.3 KDF rows (`Tls13KdfSha256`, `Tls13KdfSha384`), profile `U` only, and shall only be used within the TLS 1.3 protocol, in the words of that item; the one-call HKDF is the general service.
- IG 2.4.A: the module has one mode of operation, the approved mode, and no non-approved key-derivation service. `oxi_hkdf_sha512_extract` and `oxi_hkdf_sha512_expand`, and the Rust functions behind them, are named as deprecated entry points that perform no cryptographic operation: every call is refused, under every profile, and they are deleted by the change that advances `OXI_ABI_VERSION`. The policy no longer calls them a non-conformance.
- IG 2.4.C: each KDF service's indicator is its success return, `Ok(())` in Rust and `0` in C. A success means the module's approved function ran on inputs inside the bounds the module checks: the gate, the lengths and encodings of the tables above, and the state re-check. What a caller does outside the module's view is governed by the caller rules below, as IG 2.4.C provides for a service an operator can use outside its approved manner.
- IG 2.4.C Additional Comment 3: the indicator statement excludes by name the hidden functions that are not approved services, so that no success of theirs reads as an approved indicator: `hkdf_expand_internal` and the three `derive_with_fixed_data_internal` and two `derive_with_counter_internal` SP 800-108 functions; `prd/tls-kdf.md` adds the four TLS `_internal` functions to the same statement. The policy states that they exist for the power-up self-tests and algorithm testing, are not exported by the C library, and are not for operator use. It also excludes `oxi_hkdf_sha512_extract` and `oxi_hkdf_sha512_expand`, which return no success.

Caller rules the module cannot check, nine, each quoted from its standard or the IG. They answer IG 2.4.C, which requires the policy to say how a service an operator can use outside its approved manner is used in an approved one:

- SP 800-56C Rev. 2 §5.1: the input keying material of HKDF is "Z – A byte string that represents the shared secret", from an approved key-establishment scheme.
- SP 800-56C Rev. 2 §5.1: HKDF's `info` is the FixedInfo of the derivation, including "Label – A bit string that identifies the purpose for the derived keying material", "Context – A bit string of context-specific data appropriate for the relying key-establishment scheme/protocol and the chosen PRF-based KDF", and "[L]2 – An agreed-upon encoding of L as a bit string"; for the format and content of Context, §5.1 refers to "the specifications of FixedInfo and/or OtherInfo in [SP 800-56A] and/or [SP 800-56B]". The module's ACVP capability registers `uPartyInfo||vPartyInfo||l`.
- SP 800-56C Rev. 2 §5.3, for several derivations from one input keying material: "The values of FixedInfo1, FixedInfo2, … , and FixedInfom shall be (pairwise) distinct." A caller that makes one one-call HKDF per `info` string over the same salt and input uses a different `info` for each.
- SP 800-56C Rev. 2 §7: "An approved hash function shall be employed (whether alone or as the primitive used by HMAC) in the implementation of a one-step or two-step key-derivation method only if its output block length (in bits) is greater than or equal to s", the targeted security strength.
- SP 800-56C Rev. 2 §1: derived keying material "shall only be used as secret keying material" and "shall not be used as a key stream for a stream cipher."
- SP 800-108 Rev. 1 §4: "a KDK shall be a cryptographic key", for example one generated by an approved random bit generator. §5: "those key-derivation keys shall not be used for any purpose other than key derivation."
- SP 800-108 Rev. 1 §6.3: when several keys or parameters come from one output, "they shall be selected from disjointed (i.e., non-overlapping) segments of the KDF output."
- SP 800-108 Rev. 1 §6.5, for deriving several cryptographically separate keys: "When keying material for multiple cryptographic keys is obtained from the output of multiple executions of a particular key-derivation function using the same value for KIN", "different input data strings (e.g., Label || 0x00 || Context || [L]2) shall be used for different executions of the KDF using the same KIN." Deriving the same key again, for example to reconstruct a storage key, uses the same input.
- IG D.M, for every SP 800-108 mode the module offers: "SP 800-108 KDFs may not be used to generate asymmetric keys directly."

IG D.N, for PBKDF2:

- The module derives the SP 800-132 master key only. The §5.4 option is the operator's: Option 1a uses the master key as the data protection key; Option 1b derives it with the module's SP 800-108 KBKDF, the KDF SP 800-132 cites; Options 2a and 2b protect a randomly generated data protection key with the module's AES-GCM, AES-CCM, AES-KW or AES-KWP, with 2b first deriving with the module's SP 800-108 KBKDF. HKDF is not an option here: its input is a shared secret from key establishment, which a master key is not. IG D.N: "The module must have a CAVP validation for any approved security functions used in any of the options." The policy names the certificate of each function it lists.
- SP 800-132 §5.4: "the correctness of the DPK shall be verified." For Option 1, "whenever a password is changed, any data that is protected by the retiring password shall be recovered (e.g., decrypted) using the appropriate DPK that is associated with the retiring password, and then re-protected (e.g., encrypted) using the appropriate DKP that is associated with the revised password." For Option 2, "The means to protect the DPK(s) shall use an approved authenticated encryption mode, such as one of the modes that is defined in [3,4], or a NIST-approved encryption algorithm/mode in conjunction with a NIST-approved authentication scheme", and on a password change "any DPK that is protected by the retiring password shall be recovered (e.g., decrypted) using the MK or the derived keying material that is associated with the retiring password, and then re-protected (e.g., encrypted) using the appropriate MK or the derived keying material that is associated with a new password."
- The password minimum of 10 bytes with its justification, and the guessing bound of the table above with its arithmetic and the rule that passwords are chosen at random from at least the 94 printable ASCII characters.
- SP 800-132 §5.2, whole: "The iteration count shall be selected as large as possible, as long as the time required to generate the key using the entered password is acceptable for the users. Since the capability of user machines varies (e.g., from a smart card to high-end workstations or servers), reasonable iteration counts vary accordingly. A minimum iteration count of 1,000 is recommended. For especially critical keys, or for very powerful systems or systems where user-perceived performance is not critical, an iteration count of 10,000,000 may be appropriate." The justification: the module refuses any count below 1,000, the figure §5.2 recommends, and the count is otherwise the caller's, chosen by that rule. The only count the module chooses is the CAST's 398, under IG 10.3.A item 8.
- SP 800-132 §5.1: the salt holds at least 128 bits from an approved random bit generator.
- "keys derived from passwords, as shown in SP 800-132, may only be used in storage applications", in the words of IG D.N.
- The module has no operator authentication and does not use PBKDF2 for password hashing (IG D.N Additional Comment 2).

Other entries:

- IG 9.5.A and 9.7.B: sensitive security parameter rows for the PBKDF2 password and master key, the KBKDF key-derivation key and output, the HKDF input keying material, PRK and output, each with its zeroization.
- IG 2.4.C: the bounds a KDF success indicates include the ones this document adds to existing functions: a non-empty input keying material for HKDF-Extract and a non-empty output for HKDF-Expand.
- IG 10.3.A: the self-test row reads 44 entries and drops HKDF-SHA-1. The statement that SHA-1 is outside SP 800-56C Rev. 2 is removed. The citation of HKDF reads SP 800-56C Rev. 2 §5.
- IG 2.4.A: the C interface table gains the fifteen functions, marks the SHA-512 extract and expand deprecated and refused on every call, and the exported function count reads 358.

## Module-crate documentation

- `crates/oxicrypt-module/README.md` describes the indicator the module has: module state, and per service the success return of a service whose bounds the module enforces. Its sentence on "the service indicator that tells a caller whether a given operation ran in the approved mode" goes.
- The two zeroization statements of `oxicrypt-module` agree: entering `Error` zeroizes nothing, every service then refuses output, and ending the process is the recovery.

## Compatibility

- **Breaking for Rust callers of `oxicrypt-kdf`:** `Hkdf` no longer holds a PRK; `from_prk`, `prk`, `HkdfSha1` and `hkdf_self_test_sha1` are gone; `extract` and `expand` take caller buffers and exist for SHA-256 and SHA-384 only; `PrfHmac` has no `KDF_SERVICE`; PBKDF2 and KBKDF refuse inputs they accepted, the feedback IV among them. In this repository the callers are the C library, the ACVP harness and its tests, the quickstart, `oxicrypt-tls-kdf`'s doc examples and test, and the crate's own tests, all changed by this work.
- **Breaking for Rust code that names** `Service::HkdfSha1` or `Service::KbkdfCmacAes128`, `192` or `256`.
- **Breaking for the `oxicrypt` crate:** `HkdfPrk` is renamed `HkdfSha384Prk`.
- **Breaking under CNSA profiles:** the instantiations in the profile table now refuse.
- **C callers:** fifteen functions added; `oxi_hkdf_sha512_extract` and `oxi_hkdf_sha512_expand` deprecated, removed at ABI 5, and from this change refused on every call with `AlgorithmRestricted = 6` (breaking: they derived before); the six existing HKDF functions zero their output on a late failure. Under `Cnsa1`, `Cnsa2` and `Migration`, `oxi_hkdf_sha384_extract` and `oxi_hkdf_sha384_expand` now return `AlgorithmRestricted = 6`; `oxi_hkdf_sha384` is the function to call there. No signature changes, and no successful output changes.
- **Breaking for C callers, at ABI 4,** with no signature change: the six `oxi_hkdf_sha*_extract` and `_expand` functions return `InvalidInput = 5` for a range past the top of the address space, an output overlapping an input, an `ikm_len` of 0 (extract) and an `okm_len` of 0 (expand, which returned `0`). `OXI_ABI_VERSION` stays 4 and `abi/v4.txt` is not edited. `CHANGELOG.md` states each of these under `## [Unreleased]` as breaking.
- **Breaking for Rust callers of `oxicrypt-kdf`, from the amendment:** `Hkdf::extract` refuses an empty `ikm`, and `Hkdf::expand` and `hkdf_expand_internal` refuse an empty `okm`; the deprecated pair refuses every call. In this repository the callers are the C library, the ACVP harness, `oxicrypt-tls-kdf`, the `oxicrypt` crate's tests and the crate's own tests, all changed by this work.
- **Breaking for the `oxicrypt` crate:** the HKDF extract and expand methods return `Error::InvalidInput` for the inputs above.
- **Moving from extract and expand to the one-call HKDF:** `Hkdf::derive`, `oxi_hkdf_<hash>` and `Module::hkdf_<hash>` with the same salt, input keying material and info give the same bytes as extract followed by expand (ISC-324 compares the two). A caller that expands one PRK under several info strings makes one one-call derivation per info string and gets the same output, with no change to any derived key.

## Rulings

The project's decisions on what the documents leave open, and on what leaves scope. The merge of this document approves each.

- The existing HKDF functions, in scope: the six existing HKDF C functions refuse a range they cannot address and an overlapping output (ISC-358); HKDF-Extract refuses an empty input keying material at every layer (ISC-359); HKDF-Expand refuses an empty output at every layer (ISC-364). Bringing them into line with the new functions is the purpose of the review. The TLS key derivation functions are decided in `prd/tls-kdf.md`.
- The deprecated pair and the PBKDF2 documentation, in scope, each decided by an explicit document (Standards): the deprecated SHA-512 extract and expand stop deriving and refuse every call (ISC-365); the `Pbkdf2` rustdoc states the storage-only rule (ISC-368).
- KBKDF output used as an asymmetric key: a caller rule in the Security Policy, not a check, because the module cannot see what its output becomes (IG D.M, Standards).
- `derive_with_fixed_data_internal` and `derive_with_counter_internal`: out of scope, with no profile check, no key minimum, an empty output returning `Ok(())` and refusals that zeroize `out`. They are the ACVP harness's entry points and must run where the profile refuses. The design question is issue #315. Their success, and that of `hkdf_expand_internal`, is not the approved service indicator: they are not approved services, and the Security Policy's indicator statement excludes each by name (IG 2.4.C Additional Comment 3).
- `hkdf_expand_internal`: its profile check is out of scope for the same reason and under the same issue. It makes no state re-check of its own because every caller re-checks (**Rust interface of `oxicrypt-kdf`**, unchanged by this amendment).
- `oxi_hkdf_sha256_extract`, `oxi_hkdf_sha384_extract`, `oxi_hkdf_sha512_extract`: they derive a fixed `H` bytes into the module's zeroizing buffer and copy it through `write_out`, which re-checks the state, in place of `staged_output`. This document already specifies that path; with no caller-chosen length there is nothing for a staging cap to bound, and a refusal before the copy writes nothing.
- `oxi_hkdf_sha512_extract` and `oxi_hkdf_sha512_expand`: their removal is deferred to the ABI 5 cutover, because removing a symbol changes the ABI number and one cutover after the crate reviews changes it once. The ABI stays 4 until then, so they stay declared with unchanged signatures until then. They no longer run as an approved service or at all: every call that passes the pointer and state checks returns `AlgorithmRestricted`, under every profile, because the module has no non-approved mode to run them in (Standards; **The deprecated SHA-512 extract and expand**). Their missing Rust counterpart in the `oxicrypt` crate (parity column 17) is deferred to the ABI 5 cutover with them: a wrapper would invite new use of a function on its way out.
- ABI number: it stays 4. One ABI 5 cutover follows the crate reviews, with no release before it. The return codes this document changes take effect under ABI 4, and `CHANGELOG.md` states each as breaking. No return code is deferred to the ABI 5 cutover.
- Header contracts: those of the six existing HKDF C functions change to state the codes and order of **Failure paths**, because each contract names every code its function returns.

## Out of scope

- The power-up self-test inventory being supplied by the caller rather than by `oxicrypt-module`. It changes how the module initialises and needs its own PRD.
- The two independent internal actions for outputting a plaintext critical security parameter (IG 9.5.A).
- The profile gate on the hidden `_internal` functions, and the key minimum, the empty-output refusal and the untouched output on refusal of the five hidden SP 800-108 functions (issue #315; Rulings).
- The hidden `PrfHmac` trait returning a keyed HMAC and a MAC by value (issue #314).
- A minimum key length for HMAC and KMAC, and the other items of `oxicrypt-hmac`.
- SP 800-56C one-step KDFs and SP 800-56A ConcatKDF.
- A CMAC-based KBKDF, and KBKDF with KMAC.
- Changing the public feedback and double-pipeline functions to the counter-bearing form.
- C functions or `oxicrypt` methods for KDF hashes other than SHA-256, SHA-384 and SHA-512, and an `oxicrypt` method for the deprecated SHA-512 extract and expand.
- Removing the deprecated SHA-512 pair, which waits for ABI 5.
- Admitting PBKDF2, or any SHA-224 or SHA-3 KDF, under a CNSA profile.
- A measured PBKDF2 throughput. IG D.N asks for a justification of the iteration count, which the standard's recommendation and the selection rule give; no figure is claimed.
- Any change to the single approved mode of operation. No non-approved mode is added for the deprecated SHA-512 pair, which refuses every call instead.
- A result code for an allocation failure in the staged C functions, a library-wide change.
- `docs/validation/`, a record of gradings, which is not edited.

## Open risks

| # | Risk | Probe that settles it |
|---|---|---|
| R1 | ACVTS has no graded session for the feedback and double-pipeline form with no counter, which the public functions compute. The module's graded KBKDF sessions cover the form with a 32-bit counter before the fixed data. | An ACVTS demonstration session for `KDF` 1.0 with the new capability passes the `"none"` groups of both modes. |
| R2 | The narrowed PBKDF2 capability has not been graded. | An ACVTS demonstration session for `PBKDF` 1.0 with the new capability passes. |
| R3 | A C caller of `oxi_hkdf_sha512_extract` or `oxi_hkdf_sha512_expand` that relied on their output now gets `AlgorithmRestricted = 6` at the same ABI number. Accepted: they stay declared, refuse every call, and are deleted at the ABI 5 cutover. | ISC-365 shows every call refused under each profile; at the cutover `grep -c '^oxi_hkdf_sha512_ex' crates/oxicrypt-ffi/abi/v5.txt` returns 0. |
| R4 | A C caller that passes `okm_len` 0 to an HKDF expand function, and checks for `0`, now gets 5 at the same ABI number. | Accepted by ruling; `CHANGELOG.md` names each changed code as breaking (ISC-358, ISC-359, ISC-364). |
