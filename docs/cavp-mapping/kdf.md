# KDF handler-dispatch map

The key-derivation-function families: SP 800-108r1 KBKDF, SP 800-56Cr2
KDA-HKDF, the TLS 1.2 and TLS 1.3 KDFs, and PBKDF2 (SP 800-132 /
RFC 8018). These do **not** share a single ACVP algorithm string — each
handler reports its own `(algorithm, mode, revision)` triple, and some
are mode-less. All handlers are registered in
`acvp-harness/src/dispatch.rs`.

| ACVP algorithm | ACVP mode | Handler struct | Source file |
| --- | --- | --- | --- |
| `KDF` | — | `KbkdfHandler` | `acvp-harness/src/handlers/kbkdf.rs` |
| `KDA` | `HKDF` | `KdaHkdfHandler` | `acvp-harness/src/handlers/kda_hkdf.rs` |
| `TLS-v1.2` | `KDF` | `Tls12KdfRfc7627Handler` | `acvp-harness/src/handlers/tls12_kdf.rs` |
| `TLS-v1.3` | `KDF` | `Tls13KdfHandler` | `acvp-harness/src/handlers/tls13_kdf.rs` |
| `PBKDF` | — | `Pbkdf2Handler` | `acvp-harness/src/handlers/pbkdf2.rs` |

The `revision` string returned by each handler:

| Handler struct | ACVP revision |
| --- | --- |
| `KbkdfHandler` | `1.0` |
| `KdaHkdfHandler` | `Sp800-56Cr2` |
| `Tls12KdfRfc7627Handler` | `RFC7627` |
| `Tls13KdfHandler` | `RFC8446` |
| `Pbkdf2Handler` | `1.0` |

The two TLS handlers:

| Handler struct | Hashes answered | Functions called |
| --- | --- | --- |
| `Tls12KdfRfc7627Handler` | `SHA2-256`, `SHA2-384`, `SHA2-512` | `tls12_extended_master_secret_internal`, then `tls12_key_expansion_internal` on its master secret |
| `Tls13KdfHandler` | `SHA2-256`, `SHA2-384` | `Hkdf::extract` of `oxicrypt-kdf` for the three extract steps, and `tls13_derive_secret_internal`, bound to `Tls13Prf` |

`KdaHkdfHandler` answers the ten HKDF hashes of `oxicrypt-kdf`, SHA2-224
to SHA3-512, with the one-call `Hkdf::derive`; the module offers no HKDF
over SHA-1, and the handler refuses an `hmacAlg` of `SHA-1`.

Each TLS handler's answers are compared with NIST's for the vendored
ACVP sample slice of its algorithm in `acvp-harness/tests/round_trip.rs`:
`tls12_kdf_rfc7627_round_trip` (18 cases, `TLS-v1.2-KDF-RFC7627`) and
`tls13_kdf_rfc8446_round_trip` (30 cases, `TLS-v1.3-KDF-RFC8446`,
`SHA2-256` and `SHA2-384` in the `DHE`, `PSK` and `PSK-DHE` running
modes).

The capabilities in `acvp-harness/src/handlers/caps.rs` register what
the public functions compute. `pbkdf_capability` registers 1,000 to
10,000 iterations and passwords of 10 to 128 characters, the floors
`Pbkdf2::derive` enforces. `kbkdf_capability` registers counter mode
with a 32-bit counter before the fixed data, and feedback and double
pipeline each with `fixedDataOrder` `"none"` and `counterLength` 0, the
form the public `derive` functions compute, beside `"before fixed
data"` with 32; feedback registers `supportsEmptyIv` and
`requiresEmptyIv` false, as the public feedback function refuses an IV
of any length but the PRF output. The `caps` tests in that file assert
these values.

`Pbkdf2Handler`'s answers are compared in `pbkdf2_aft_round_trip` with
the 33 cases of `PBKDF-1.0/kat-slice.json`, three per hash over the
eleven hashes. That slice is not issued by NIST: `scripts/gen-kdf-vectors.py`
computes it with Python's `hashlib`, independently of the module, and
refuses to write it unless its PBKDF2 reproduces NIST's answer for the
power-up self-test case (ACVP-Server `PBKDF-1.0`, tgId 1, tcId 24).

`Tls12KdfRfc7627Handler` answers a test case whose `sessionHash` is not
the hash's output length, or whose randoms are not 32 bytes, with an
error. Each handler refuses any other hash, and
`Tls12KdfRfc7627Handler` a `keyBlockLength` outside 8 to 2048 bits, as an
unsupported parameter before reading any test case.
