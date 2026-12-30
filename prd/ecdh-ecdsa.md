# The module agrees on keys with ECDH and signs and verifies with ECDSA, on P-256 and P-384

Status: approved, with its acceptance criteria in `ISA.md`, by the merge of the pull request that adds this file.

This is the specification of the elliptic-curve family: ephemeral ECDH and ECDSA on the curves P-256 and P-384, the curve arithmetic under them, and the C and Rust interfaces to them. It is written against the module as `prd/module.md` and `prd/drbg.md` specify it.

## Terms

- **Curve.** P-256 or P-384 as SP 800-186 defines them. `n` is the order of the base point `G`, `p` the field prime, and `h` the cofactor, which is 1 for both.
- **Private key `d`.** An integer in [1, n − 1]. **Public key `Q`.** The point `d·G`.
- **ECDH.** Elliptic-curve Diffie-Hellman: the Ephemeral Unified Model of SP 800-56A Rev. 3 §6.1.2.2, up to and including the shared secret.
- **Shared secret `Z`.** The x-coordinate of `d·Q` for one's own `d` and the peer's `Q`, as a string of 32 bytes on P-256 and 48 on P-384.
- **Ephemeral key.** A key pair generated for one key agreement and destroyed after it.
- **ECDSA.** The signature algorithm of FIPS 186-5 §6. **`k`.** The per-message secret number of a signature. **`r` and `s`.** The two integers of a signature.
- **Sampler.** The procedure that turns output of a random bit generator into an integer in [1, n − 1]. It produces every `d` and every `k`.
- **Full validation.** The four checks of SP 800-56A Rev. 3 §5.6.2.3.3 on a public key, the last of which computes `n·Q`.
- **Pairwise consistency test.** A test on a key pair, run before the pair is first used or leaves the function that made it.
- **Uncompressed point.** The SEC 1 encoding `0x04 ‖ X ‖ Y`: 65 bytes on P-256 and 97 on P-384.
- **Raw signature.** `r ‖ s`, each at the byte length of `n`: 64 bytes on P-256 and 96 on P-384.
- **Key handle.** The C object that holds one private key.
- **Approved-service gate, final state check, error state, testing interface.** As `prd/aes.md` defines them.
- **KAS-ECC-SSC.** The name the validation certificate gives to a tested shared-secret computation on elliptic curves.
- **ACVP.** The protocol by which NIST's server tests an algorithm implementation.

## Review scope

- `crates/oxicrypt-ecdh`
- `crates/oxicrypt-ecdsa`
- `crates/oxicrypt-ffi/src/lib.rs`: `oxi_ecdh_*`, `oxi_ecdsa_*`
- `crates/oxicrypt-ffi/src/ecc.rs` (added by this feature)
- `crates/oxicrypt-ffi/include/oxicrypt.h`: `oxi_ecdh_*`, `oxi_ecdsa_*`
- `oxicrypt/src/ops.rs`: `ecdh_*`, `ecdsa_*`

`oxicrypt-ecdsa` holds the field, scalar and point arithmetic of both curves, the sampler, ECDSA, and the ECDH implementation in its module `ecdh`. `oxicrypt-ecdh` re-exports the ECDH services and holds no arithmetic and no secret. The feature also adds one variant to `RbgError` in `oxicrypt-module`, its result code 35 to `crates/oxicrypt-ffi/src/error.rs` and `abi/v4.txt`, and `Error::RbgOutputRejected` for that code to `oxicrypt/src/error.rs`. In those files only the mapping and the `Display` text of the new variant are added. The C functions this feature adds live in `crates/oxicrypt-ffi/src/ecc.rs`. Every `oxi_ecdh_*` and `oxi_ecdsa_*` function that exists before it stays in `lib.rs`, `oxi_ecdsa_p256_verify` and `oxi_ecdsa_p384_verify` included.

## Standards

| Design call | Document and clause | Verbatim quote | What it decides |
|---|---|---|---|
| The ECDH claim is the shared secret alone | `NIST.FIPS-140-3-IG` D.F Scenario 2 | "A CAVP-tested compliance with the derivation of a shared secret Z in one or more of the key agreement schemes in Section 6 of SP 800-56Arev3." | The module claims path (1), KAS-ECC-SSC, for the Ephemeral Unified Model. It claims no key derivation as part of the scheme and no key confirmation. |
| What the claim contains | `NIST.FIPS-140-3-IG` D.F Scenario 2 | "The shared secret computation portion of a key agreement scheme includes, as applicable, the domain parameter generation (if using the FIPS-186 primes) or selection, public key validation, key pair generation, the computation of the Diffie-Hellman or MQV primitives" | Curve selection, ECDH key generation, validation of the peer key and the primitive are one service per curve. |
| Shared-secret testing is an algorithm test | `NIST.FIPS-140-3-IG` 2.4.B Additional Comment 1 | "it will be awarded an algorithm certificate, KAS-SSC, rather than a CVL certificate." | No ECC CDH component is registered or claimed. |
| The module obtains the assurances itself | `NIST.FIPS-140-3-IG` D.F Additional Comment 5 | "The module shall obtain these assurances if it receives the necessary input(s) to perform them." | Validation of the peer key and of the generated key is inside every ECDH call. No caller can skip it. |
| Policy names the scheme | `NIST.FIPS-140-3-IG` D.F | "The module’s Security Policy shall state which key agreement algorithms and algorithm components have been implemented and CAVP-tested." | The Security Policy rows read KAS-ECC-SSC, Ephemeral Unified Model, P-256 and P-384. |
| Policy names the variety | `NIST.FIPS-140-3-IG` D.F Additional Comment 12 | "the module’s Security Policy shall indicate whether the scheme is of the Diffie Hellman or the MQV variety." | The Security Policy says Diffie-Hellman. |
| The ECDH self-test | `NIST.FIPS-140-3-IG` D.F | "For the ECC Diffie-Hellman CAST, it is sufficient to choose any NIST-recommended curve" | A test on one curve would meet the clause. Rulings keep one per curve. In each, the peer key is in the subgroup and the private key is in [2, n − 2]. |
| ECC and finite-field tests are separate | `NIST.FIPS-140-3-IG` D.F | "one CAST for the Finite Field Cryptography (FFC) methods and one CAST for the Elliptic Curve Cryptography methods, if both the FFC and ECC methods are implemented" | The ECDH tests do not stand in for the DH-3072 test, nor it for them. |
| Signature self-tests | `NIST.FIPS-140-3-IG` 10.3.A | "a CAST shall be performed using at least one of the schemes approved for use in the approved mode." | A signing and a verification known-answer test are required. Rulings keep them on both curves. |
| The signing self-test fixes `k` | `NIST.FIPS-140-3-IG` 10.3.A | "For a KAT, this requires the randomization parameter be fixed." | Signing under a given `k` exists for the self-test and for ACVP, and is no service. |
| When a pairwise test runs | `NIST.FIPS-140-3-IG` 10.3.A Additional Comment 1 | "The PCT shall be performed either prior to the first exportation or prior to the first operational use for module generated keys. PCT is not required by AS10.35 when importing a key or key pair from outside of the module’s cryptographic boundary." | Every generated pair is tested inside the function that generates it. The test on import is the module's own addition. |
| Form of the ECDH pairwise test | `NIST.FIPS-140-3-IG` 10.3.A Additional Comment 1 | "a PCT that mimics the shared secret computation using the recent generated key pair and a known key pair with the same domain parameters and comparing the shared secret computation values" | The new pair and a fixed pair of the same curve compute `Z` in both directions, and the two values are compared. |
| A shared secret is a key for output rules | `NIST.FIPS-140-3-IG` 9.5.A | "An intermediate computational parameter, such as a shared secret in a key agreement scheme, is considered a key for the purposes of this Implementation Guidance if an actual key can be derived from this intermediate value without the knowledge of any other CSPs." | `Z` is in the SSP table as a CSP that is output in plaintext. The Security Policy does not call it "not a key". |
| What the caller does with `Z` | `NIST.FIPS-140-3-IG` 2.4.C | "the Security Policy shall clarify how to use the service in an approved manner" | The module cannot see what consumes `Z`. The Security Policy tells the caller to give it only to an approved key derivation and then destroy it. |
| Every service has an indicator | `NIST.FIPS-140-3-IG` 2.4.C Additional Comment 5 | "This IG makes it clear that an indicator is required for every approved security service as defined in Group 1" | The Security Policy states the indicator of each service of this family, a refused signature included. |
| How the random input of a key is made | `NIST.FIPS-140-3-IG` D.H | "The Security Policy shall state how the resulting symmetric key or seed is generated." | The Security Policy states that `d` and `k` are made from the output of the module's DRBG by the sampler. |
| Strength of the agreed key | `NIST.FIPS-140-3-IG` D.B | "the transport SSP or SSP agreement method shall be of equal or greater strength than the SSP being transported or established." | The Security Policy gives 128 bits for P-256 and 192 for P-384, with the caveat for a key of greater strength. |
| Approved curves | `NIST.FIPS-140-3-IG` C.A | "Elliptic curves approved for use in ECDSA are specified in SP 800-186, as implemented in FIPS 186-5." | Only P-256 and P-384 are offered. No allowed curve is. |
| Which signature tests | `NIST.FIPS-140-3-IG` C.K | "CAVP tests done Feb 5, 2024, or later shall be FIPS 186-5 tests" | The ACVP registrations for ECDSA name FIPS 186-5. |
| A failed test stops the module | `ISO.IEC.19790-2012` 7.10.1 | "If a cryptographic module fails a self-test, the module shall [10.07] enter an error state" | A failed pairwise test, on generation or on import, puts the module in the error state. |
| No verdict in the error state | `ISO.IEC.19790-2012` 7.10.1 | "The cryptographic module shall not [10.09] perform any cryptographic operations or output control and data via the control and data output interface while in an error state." | Every function of the family makes the final state check before it releases a key, a signature, `Z` or a verdict. |
| A test beyond those required | `ISO.IEC.19790-2012` 7.10.1 | "A cryptographic module may perform other pre-operational or conditional critical functions test in addition to the tests specified in this International Standard." | The import test is a conditional test of the module, and its failure is a self-test failure. |
| Rejected draws are secret | `ISO.IEC.19790-2012` 7.9.1 | "Hash values of passwords, RBG state information and intermediate key generation values shall [09.04] be considered as CSPs." | A draw the sampler rejects is wiped like one it accepts. |
| Temporary values | `ISO.IEC.19790-2012` 7.9.7 | "Temporarily stored SSPs and other stored values owned by the module should be zeroised when they are no longer needed for future use." | At Level 1 this is a recommendation. The duty to destroy comes from the SP 800-56A and FIPS 186-5 rows below, and the module wipes every such value. |
| The sampler | `NIST.SP.800-56Ar3` 5.6.1.2.2 | "6. If (c > n – 2), then go to step 4. 7. d = c + 1." | A draw `c` of the bit length of `n` is accepted when it is at most `n − 2`, and the result is `c + 1`. |
| The generator's strength | `NIST.SP.800-56Ar3` 5.6.1.2.2 | "If s is not the maximum security strength that can be supported by the domain parameters, then return an ERROR indication as the status and (Invalid_d, Invalid_Q) as the key pair" | The strength is fixed per curve, 128 and 192 bits. A generator of lower strength is refused and no key material is returned. |
| What "equivalent" means | `NIST.SP.800-56Ar3` 4.1 | "Two processes are equivalent if, when the same values are input to each process (either as input parameters or as values made available during the process), the same output is produced." | Returning the draw itself is not equivalent to returning the draw plus one, so the sampler is written as printed. |
| The owner validates its own key | `NIST.SP.800-56Ar3` 5.6.2.1.3 | "The owner generates the key pair as specified in Section 5.6.1 and performs a full public-key validation or an … equivalent procedure as part of its generation process" | Key generation runs full validation on the `Q` it has computed, before the pairwise test. |
| Only the owner generates an ephemeral key | `NIST.SP.800-56Ar3` 5.6.2.1.2 | "an ephemeral key pair shall only be generated by its owner.)" | ECDH has no key import. |
| Full validation, first step | `NIST.SP.800-56Ar3` 5.6.2.3.3 | "1. Verify that Q is not the identity element Ø." | The decoder refuses every encoding of the identity. |
| Full validation, last step | `NIST.SP.800-56Ar3` 5.6.2.3.3 | "4. Compute nQ (using elliptic curve arithmetic), and verify that nQ = Ø." | The validator multiplies `Q` by `n` and refuses a result other than the identity. |
| Validation stops at the first failure | `NIST.SP.800-56Ar3` 5.6.2.3.3 | "If any of the above verifications fail, immediately output an error indicator and … exit without further processing." | The four checks run in the printed order, and nothing is computed with a key that failed one. |
| One use of an ephemeral key | `NIST.SP.800-56Ar3` 5.6.3.3 | "An ephemeral private key shall be used in exactly one key-establishment transaction. After its use, an ephemeral private key shall be destroyed as soon as possible." | The shared-secret call takes the private key away from the caller and destroys it on every path. No function returns the key's bytes or accepts them, and its types implement neither `Copy` nor `Clone`. A `fork` copies the key with the rest of the process, and the library does not detect it, so one use holds for a caller that uses the key in one process only. |
| An invalid peer key destroys the private key | `NIST.SP.800-56Ar3` 6.1.2.2 | "If assurance of public key validity cannot be obtained, destroy the ephemeral private key" | A refused peer key does not leave the private key usable for a second attempt. |
| The primitive's failure | `NIST.SP.800-56Ar3` 5.7.1.2 | "2. If P = Ø, destroy all intermediate values used in the attempted computation of P, then output an error indicator, and exit this process without further processing." | An identity result is an error, and the point and scalar copies are wiped. |
| The primitive's intermediates | `NIST.SP.800-56Ar3` 5.7.1.2 | "4. Destroy the results of all intermediate calculations used in the computation of Z (including P and z)." | The product point, its affine form and the field element are wiped on success as on failure. |
| `Z` is a CSP | `NIST.SP.800-56Ar3` 5.8 | "(each copy of) Z shall be treated as a critical security parameter in a cryptographic module and destroyed immediately following its use." | The Rust type of `Z` wipes itself. The module keeps no copy after the call. |
| What `Z` is for | `NIST.SP.800-56Ar3` 5.8 | "The shared secret shall be used only by an approved key-derivation method (as specified in SP 800-56C) and shall not be used for any other purpose." | The duty is the caller's, stated in the Security Policy. |
| Local copies are destroyed | `NIST.SP.800-56Ar3` 4.1 | "potentially sensitive locally stored data is an obligation of all implementations." | Every local that holds `d`, `k`, `Z` or a value derived from them is wiped on every exit. |
| A destroyed key stays destroyed | `NIST.SP.800-57pt1r5` 8.3.3 | "Asymmetric private ephemeral key-agreement keys shall transition to the destroyed state immediately after use (see SP 800-56A)." | No interface returns or re-creates an ECDH private key. |
| The module's generator makes the key | `NIST.SP.800-133r2` 4 | "Random bit strings required for the generation of cryptographic keys shall be obtained from the output of an approved random bit generator (RBG)" | `d` and `k` come from a DRBG of the module, as `prd/drbg.md` specifies for every service that takes one. |
| A signature key has one purpose | `NIST.FIPS.186-5` 6 | "ECDSA keys shall not be used for any other purpose (e.g., key establishment)." | ECDSA keys and ECDH keys are different types. No interface turns one into the other, and no private scalar can be read from a key. |
| Key generation by an equivalent | `NIST.FIPS.186-5` A.2.2 | "The following process or its equivalent may be used to generate an ECDSA key pair:" | ECDSA keys are generated with the sampler of the SP 800-56A row above. That it draws again after a rejected draw, up to a bound, is a ruling and does not rest on this clause. |
| A new `k` for each signature | `NIST.FIPS.186-5` 6.4.1 | "A value k shall be generated at each invocation of the signature generation algorithm." | The module draws `k`. No service signs under a `k` the caller chose. |
| How `k` is made | `NIST.FIPS.186-5` A.3 | "Two methods are provided for the random generation of k; one of these two methods or another approved method shall be used." | `k` comes from the same sampler as `d`. |
| `k` is protected | `NIST.FIPS.186-5` 6.3 | "This secret number shall be protected from unauthorized disclosure and modification." | `k`, its inverse and the products that hold `d` are wiped before signing returns. |
| A zero `r` or `s` | `NIST.FIPS.186-5` 6.4.1 | "Otherwise, if r = 0 or if s = 0, then go to Step 3." | Signing draws a new `k` for this cause alone. |
| Range of `r` and `s` | `NIST.FIPS.186-5` 6.4.2 | "1. Verify that both r and s are integers in the interval [1, n − 1]. Output “reject” if verification fails." | Verification checks the range before the signature arithmetic. |
| The ACVP answer for `r` or `s` out of range | `NIST.ACVP.draft-fussell-acvp-ecdsa` 9.4 | "Whether or not the signature verified" | This is the meaning of `testPassed`. The specification has no separate answer for a value out of range. FIPS 186-5 6.4.2 rejects such a signature, so the harness answers `testPassed: false`. |
| An identity result | `NIST.FIPS.186-5` 6.4.2 | "Output “reject” if R1 is the identity element (the point at infinity)." | Verification refuses it as a failed signature. |
| The verifier checks the key | `NIST.FIPS.186-5` 6.4.2 | "The validity of the public key Q should also be checked (see Appendix D.1 of SP 800-186 [5])." | Verification runs full validation on the public key first. |
| Nothing but success is acceptance | `NIST.FIPS.186-5` 3.3 | "if a verification or assurance process fails, the digital signature shall be considered invalid." | An invalid key and a malformed signature share one code, a failed signature has another, and neither is a success. |
| Hash strength | `NIST.FIPS.186-5` 6.1.1 | "A hash function that provides a lower security strength than is associated with the bit length of n shall not be used." | P-256 signs and verifies with SHA-256 and P-384 with SHA-384. |
| What an owner needs for an imported key | `NIST.FIPS.186-5` 3.1 | "the intended signatory (now the key pair owner) shall obtain (1) assurance of the validity of the public key and (2) assurance that they actually possess the associated private key." | Import validates the derived `Q` and signs and verifies with the pair. |
| Validity of an imported key | `NIST.SP.800-89` 5.1 | "3. Intended owner validation. The intended owner performs an explicit public key validation (see Section 5.3) and receives an indication of validity." | Full validation of the derived `Q` gives the owner this assurance. |
| Limit of the import test | `NIST.SP.800-89` 6.3 | "When assurance of private key possession is explicitly provided using one of the methods described above, the assurance_time shall be recorded." | The module's sign-and-verify test shows that the pair is consistent. It is not the owner's assurance of possession: for that the owner signs its own assurance message with the signing service and records the time, and the Security Policy says so. |
| The curves have cofactor 1 | `NIST.SP.800-186` 3.2.1 | "For pseudorandom curves, the cofactor h = 1, so the order n is prime." | The primitive multiplies by `d` alone. |
| The `n·Q` step on these curves | `SEC1-v2` 3.2.2.1 | "In Step 4, it may not be necessary to compute the point nQ." | The step could be skipped by an equivalence argument. The module computes it. |
| Point encoding | `SEC1-v2` 2.3.3 | "otherwise if point compression is off, the leftmost octet indicates that point compression is off, and the remainder of the octet string contains the x-coordinate followed by the y-coordinate." | Public keys are uncompressed points. |
| No other point format | `RFC.8422` 5.1.2 | "MUST NOT support other formats for curves defined in this specification." | Compressed and hybrid points are refused. |
| Coordinate length | `RFC.8446` 4.2.8.2 | "For P-256, this means that each of X and Y use 32 octets, padded on the left by zeros if necessary. For P-384, they take 48 octets each." | 65 and 97 bytes, the TLS key share as sent. |
| Length of `Z` | `RFC.8446` 7.4.2 | "leading zeros found in this octet string MUST NOT be truncated." | `Z` is always 32 or 48 bytes. |
| Signature encoding in TLS | `RFC.8446` 4.2.3 | "The signature is represented as a DER-encoded [X690] ECDSA-Sig-Value structure." | The module takes and gives raw signatures. Conversion to and from DER is done by the `oxicrypt` crate, outside the module. |
| No low-`s` rule | `SEC1-v2` 4.1.3 | "The signer may replace (r, s) with (r, −s mod n), because this is an equivalent signature." | Verification accepts either form. |
| ECDH known answers | `RFC.5903` 8 | "The Diffie-Hellman shared secret value is girx." | The self-tests use the values of §8.1 and §8.2, whose private keys are in [2, n − 2]. |
| P-384 signature known answer | `RFC.6979` A.2.6 | "A.2.6. ECDSA, 384 Bits (Prime Field)" | The P-384 self-test signs under the `k` printed there and compares `r` and `s`. The P-256 self-test uses A.2.5. |

## User outcomes

- **A TLS implementation** generates an ECDH key and gets back a key object and a public key to send. It gives the key object and the peer's public key to one call and gets `Z`. After that call the key is gone, whether the call succeeded or not. It gives `Z` to the module's TLS key derivation and drops it.
- **The same implementation** verifies a peer's ECDSA signature and gets one of three answers that cannot be confused: success, a signature that does not verify, or an input that is not a valid key or signature. In Rust, success is `Ok(())` and nothing else is.
- **A signer** generates or imports a key, signs messages and reads the public key. It cannot read the private key back, copy the key, or supply `k`.
- **A C caller** does all of this through key handles and the general DRBG handle `OxiDrbg`, with the checks in the order `prd/drbg.md` gives. A **Rust caller** does it through the `oxicrypt` crate with the same services, checks and refusals.
- **An operator** on the CNSA 1.0 or Migration profile uses P-384 for all of it, key generation and signing included, with a DRBG that profile admits. P-256 is refused there with `AlgorithmRestricted`.
- **An operator** whose module has failed a pairwise test, on a generated or an imported key, sees `ConditionalTestFailed` once and `NotOperational` from every later call.
- **A laboratory** drives fixed-`d` and fixed-`k` computations through testing interfaces that the validated library does not contain.

## Interfaces

Names are given for P-256. Each has a P-384 form with `p384`, `P384`, `sha384`, and the lengths 48, 97 and 96 in place of 32, 65 and 64.

### `oxicrypt-ecdh`

```rust
pub struct EcdhP256PrivateKey { /* d */ }
pub struct SharedSecretP256 { /* Z, 32 bytes */ }
impl SharedSecretP256 { pub fn as_bytes(&self) -> &[u8; 32]; }
pub fn generate_keypair_p256<R: Rbg>(rbg: &mut R) -> Result<(EcdhP256PrivateKey, [u8; 65]), Error>;
pub fn compute_shared_secret_p256(key: EcdhP256PrivateKey, peer_public_key: &[u8; 65]) -> Result<SharedSecretP256, Error>;
pub fn self_test() -> Result<(), SelfTestFailure>;
pub fn self_test_p384() -> Result<(), SelfTestFailure>;
pub const KATS: &[KatEntry];
```

- The implementation is the module `ecdh` of `oxicrypt-ecdsa`, where the arithmetic is in reach. `oxicrypt-ecdh` re-exports these items under these names, with the length constants `PRIVATE_KEY_LEN` and `PUBLIC_KEY_LEN` and their P-384 forms, and with the fault seam: `seam::corrupt_next_pk` and `seam::disarm`, and one switch each for a failed validation of the generated key, a module failure between the computation of `Z` and its release, and a failed known-answer test. The ECDH seam is armed apart from the ECDSA one. Its `KATS` table registers the two self-tests, and its `fault-injection` and `testing-interfaces` features turn on those of `oxicrypt-ecdsa`.
- `EcdhP256PrivateKey` and `SharedSecretP256` implement none of `Clone`, `Copy`, `PartialEq`, `Eq`, `Hash`, `Display`, `Deref` and `AsRef<[u8]>`. Their `Debug` prints the type name. Each wipes its contents when dropped. The key has no constructor from bytes and no accessor.
- `generate_keypair_p256`, in order: the approved-service gate for `Service::EcdhP256`; `RbgTooWeak` for a generator below 128 bits; the sampler; `Q = d·G`; full validation of `Q`; the pairwise test; the final state check. A failed validation of the generated `Q` or a failed pairwise test wipes the pair, enters the error state and returns `ConditionalTestFailed`. A generator error, or `RbgOutputRejected` from the sampler, wipes what was drawn and is returned as it is, with the module operational.
- `compute_shared_secret_p256` takes the key by value, so the key is dropped and wiped on every return. In order: the approved-service gate; full validation of the peer key and the primitive, which stop at the first failure and hold their result; the final state check, which precedes every answer but the gate's; then `InvalidInput` for a peer key that failed validation or an identity result, or `Z`.
- One service per curve covers key generation, validation and the shared secret: `Service::EcdhP256` and `Service::EcdhP384`.
- The pairwise test computes `Z` from the new `d` and the public key of the RFC 5903 pair of the curve, and from the private key of that pair and the new `Q`, and compares the two with `oxicrypt_module::ct_eq`.
- Testing interfaces, compiled only under `testing-interfaces` and hidden: `compute_shared_secret_p256_internal(d: &[u8; 32], peer_public_key: &[u8; 65]) -> Result<[u8; 32], Error>`, admitted by `require_self_test_started`, for ACVP vectors that supply `d` and for the timing tool. The self-tests and the pairwise test use their fixed private keys through functions private to the crate, which are in every build.

### `oxicrypt-ecdsa`

```rust
pub struct EcdsaP256PrivateKey { /* d, Q */ }
impl EcdsaP256PrivateKey {
    pub fn generate<R: Rbg>(rbg: &mut R) -> Result<Self, Error>;
    pub fn from_bytes<R: Rbg>(d: &[u8; 32], rbg: &mut R) -> Result<Self, Error>;
    pub fn sign_sha256<R: Rbg>(&self, rbg: &mut R, message: &[u8]) -> Result<[u8; 64], Error>;
    pub fn public_key(&self) -> Result<[u8; 65], Error>;
}
pub fn verify(public_key: &[u8; 65], message: &[u8], signature: &[u8; 64]) -> Result<(), SignatureError>;
#[non_exhaustive] pub enum SignatureError { Mismatch, Module(Error) }
pub fn self_test() -> Result<(), SelfTestFailure>;
pub const KATS: &[KatEntry];
```

- Each curve has its own module, `p256_ecdsa` and `p384_ecdsa`, and the two hold the same function names: `p256_ecdsa::verify` and `p384_ecdsa::verify`, and likewise `self_test` and the testing interfaces. The key types, `SignatureError`, which is one type for both curves, and `KATS`, which registers both self-tests, are at the crate root.
- `EcdsaP256PrivateKey` has the trait rules of `EcdhP256PrivateKey` and no accessor for `d`.
- `generate`, under `Service::EcdsaP256Keygen`: the gate; `RbgTooWeak`; the sampler; `Q = d·G`; full validation of `Q`; the pairwise test, which signs a fixed message under a fresh `k` and verifies it; the final state check. A failed validation or test wipes the pair, enters the error state and returns `ConditionalTestFailed`. The test fails when its signature does not verify, and when eight draws of `k` each give a zero `r` or `s`. A generator error, or `RbgOutputRejected` from the sampler, for `d` or for the `k` of the test, wipes the pair and is returned as it is, with the module operational.
- `from_bytes` is import, under the same service: the gate; `InvalidInput` for a `d` that is 0 or at least `n`; `RbgTooWeak`; `Q = d·G`; full validation of `Q`; the same pairwise test with the same results; the final state check. The generator serves only the `k` of the test.
- `sign_sha256`, under `Service::EcdsaP256Sign`: the gate; the refusal of a message longer than the hash admits, as the hash gives it; `RbgTooWeak`; the hash of the whole message, once; then up to 8 draws of `k`, each followed by the signature computation, a new draw being made only when `r` or `s` is zero; the final state check. Eight zero results do not come from working arithmetic: the function enters the error state and returns `ConditionalTestFailed`. `k`, its inverse, `r·d`, `e + r·d` and the digest are wiped before every return.
- `verify`, under `Service::EcdsaP256Verify`: the gate; full validation of the public key, the range check of `r` and `s`, the hash and the computation, which stop at the first failure and hold their result; the final state check, which precedes every answer but the gate's; then `Err(SignatureError::Module(Error::InvalidInput))` for a key that failed validation, an `r` or `s` out of range or a message the hash refuses, `Err(SignatureError::Mismatch)` for a signature that does not verify, an identity result included, or `Ok(())`. `SignatureError::Module` carries every refusal. A mismatch is not a variant of `oxicrypt_module::Error`, as `MacError` of `prd/hash-and-hmac.md` is not.
- `public_key` makes the final state check and returns the stored encoding.
- No service takes a raw private key and returns its public key. A caller who holds a private key imports it and reads the public key from the key object.
- The hash pairing is fixed: SHA-256 with P-256 and SHA-384 with P-384. No function takes a digest.
- The self-tests sign under the `k` of RFC 6979 A.2.5 and A.2.6 and compare `r` and `s`, then verify that signature and refuse an altered one.
- Testing interfaces, compiled only under `testing-interfaces` and hidden, each admitted by `require_self_test_started` and none by a profile. A `compile_fail` doctest per name shows that a build without the feature does not have it. The self-tests use functions private to the crate.
  - `sign_with_k(d: &[u8; 32], message: &[u8], k: &[u8; 32]) -> Result<[u8; 64], Error>` and `derive_public_key(d: &[u8; 32]) -> Result<[u8; 65], Error>`, for ACVP vectors that fix `d` and `k`. Each returns `InvalidInput` for a `d` or `k` out of range. The earlier `_internal` forms of the two are merged into them.
  - `verify_internal(public_key: &[u8; 65], message: &[u8], signature: &[u8; 64]) -> Result<(), SignatureError>`, which is `verify` without the profile gate. The ACVP harness answers `testPassed: true` for `Ok(())`, and `testPassed: false` for `Mismatch` and for `Module(Error::InvalidInput)`. Any other error fails the run.
  - `private_scalar(&self) -> Result<[u8; 32], Error>`, because ACVP key generation reports `d`.
  - `validate_public_key(public_key: &[u8; 65]) -> Result<(), Error>`, which is full validation alone, `InvalidInput` on failure, for ACVP key verification.
  - `scalar_mul(k: &[u8; 32]) -> Result<(), Error>` and `scalar_invert(a: &[u8; 32]) -> Result<(), Error>`, the two operations the timing tool measures. Each reduces its input modulo `n` with no branch on the value, runs the one operation, on the base point for the multiplication, and gives the result to `core::hint::black_box`. Neither returns a value computed from its input.

### The arithmetic and the sampler

- The field, scalar and point types of both curves, the decoder, the sampler, and every function on them are private to `oxicrypt-ecdsa`. Another crate can name none of them: it cannot build a point or a scalar, multiply, or read limbs. The services above and the testing interfaces are the only ways to the arithmetic from outside the crate.
- The three types of each curve implement neither `Copy` nor `Clone`, wipe their limbs when dropped, and print only their type name under `Debug`.
- Full validation is one decoder per curve, from an uncompressed point to a point or a refusal. It makes its checks in the printed order: the encoding and the identity, the range of both coordinates, the curve equation, `n·Q`.
- `n·Q` is computed by a routine that multiplies a point by the constant `n`, read as bits of a public constant. It does not go through `Scalar`, which cannot hold `n`. The input is public, so the routine need not run in constant time.
- The sampler draws the byte length of `n` from the generator, accepts a draw `c` that is at most `n − 2`, and returns `c + 1`. It makes at most 64 draws. A generator error is returned as it is. After 64 rejected draws it returns `Error::Rbg(RbgError::OutputRejected)`. Every draw is wiped.
- The module `p384_stub` does not exist.

### The C interface

Every function follows the order of checks of `prd/drbg.md`: pointers and lengths, then overlapping ranges; the module state; the profile for the algorithm and then for the DRBG; a handle inherited from another process; a handle in use; the inputs, then a DRBG that is too weak; the operation. Key handles follow `prd/aes.md`: a header with a kind and a magic number, `Internal = 255` when memory cannot be had, the module state read again before `*out` is written, and `wipe_and_free`. An ECDSA key is only read by the calls that use it, so its handle has no busy guard. The ECDH shared-secret call destroys its handle and needs exclusive use of it, as `_free` does. A key of this family is not built in place as an AES key is: the Rust constructor returns it, it is copied into the handle's allocation and the copy the constructor returned is wiped when it drops, and the shared-secret call, once its checks have passed, moves the ECDH key once out of the allocation; on every return of that call the allocation is wiped. Outputs are staged and written by `write_all`, which reads the state again and zeroes what it had written when a copy is refused.

```c
int oxi_ecdh_p256_private_key_new_generate_rbg(OxiDrbg *drbg, uint8_t *public_key_out, OxiEcdhP256PrivateKey **out);
int oxi_ecdh_p256_private_key_shared_secret(OxiEcdhP256PrivateKey **key, const uint8_t *peer_public_key, uint8_t *shared_secret_out);
void oxi_ecdh_p256_private_key_free(OxiEcdhP256PrivateKey *key);
int oxi_ecdsa_p256_verify(const uint8_t *public_key, const uint8_t *msg, size_t msg_len, const uint8_t *sig);
int oxi_ecdsa_p256_private_key_new_generate_rbg(OxiDrbg *drbg, OxiEcdsaP256PrivateKey **out);
int oxi_ecdsa_p256_private_key_new_import_rbg(const uint8_t *d, OxiDrbg *drbg, OxiEcdsaP256PrivateKey **out);
int oxi_ecdsa_p256_private_key_sign_sha256_rbg(const OxiEcdsaP256PrivateKey *key, OxiDrbg *drbg, const uint8_t *msg, size_t msg_len, uint8_t *sig_out);
int oxi_ecdsa_p256_private_key_public_key(const OxiEcdsaP256PrivateKey *key, uint8_t *public_key_out);
void oxi_ecdsa_p256_private_key_free(OxiEcdsaP256PrivateKey *key);
```

- `oxi_ecdh_p256_private_key_shared_secret` consumes the key. It looks at `key` before its other arguments. A NULL `key` or `*key` returns `NullPointer = 10`. A `*key` that is a handle of another kind, of those that carry the handle header, returns `InvalidInput = 5` and is left alone, whatever the other arguments are. Once `*key` is found to be an ECDH key handle of the curve, the function owns it: the handle is wiped and freed and `*key` is set to NULL before the function returns, whatever it returns, a NULL in another argument and a refused module state included.
- `oxi_ecdsa_p256_verify` returns, in order: `NullPointer = 10`; `InvalidInput = 5` for a length above `SIZE_MAX / 2`; `NotOperational = 1`; `AlgorithmRestricted = 6`; then, after the work is done and its result held, `NotOperational = 1` from the final state check; `InvalidInput = 5` for a public key that fails validation, for an `r` or `s` outside [1, n − 1], and for a message the hash refuses; `TagMismatch = 22` for a signature that does not verify; `Ok = 0`.
- Key generation, import and signing return the codes of the DRBG handle as `oxi_aes_gcm_seal` does, and `RbgTooWeak = 31`. Import checks `d` before the strength of the DRBG. `ConditionalTestFailed = 3`, with the module in its error state, is returned for a failed validation of the module's own key, a failed pairwise test, and eight zero results in signing. `RbgOutputRejected = 35` is returned when the sampler has used all its draws.
- These functions of earlier ABI numbers stay declared until ABI 5 and are marked deprecated in the header, each naming its replacement. Every call that passes their pointer and state checks returns `AlgorithmRestricted = 6` under every profile, and they compute nothing. The header says that from these functions the code means the function is retired. They are `oxi_ecdh_p256_generate_keypair` and `oxi_ecdh_p256_compute_shared_secret`, which pass a raw private key across the interface, `oxi_ecdsa_p256_sign_with_k`, which signs under a caller's `k`, and `oxi_ecdsa_p256_derive_public_key`, which takes a raw private key and runs no test on it. The first three and their P-384 forms refuse from the TLS build. `oxi_ecdsa_p256_derive_public_key` and its P-384 form are marked deprecated in the TLS build and refuse from the signing build, which adds the import function their header names as the replacement.
- These stay declared until ABI 5, deprecated, and keep working with a typed DRBG handle, as `prd/drbg.md` provides: `oxi_ecdsa_p256_private_key_new_generate` and `oxi_ecdsa_p256_private_key_sign_sha256`. They make the checks of their `_rbg` forms.

### The `oxicrypt` crate

```rust
impl Module {
    pub fn ecdh_p256_generate(&self, drbg: &mut Drbg) -> Result<(EcdhP256PrivateKey, [u8; 65]), Error>;
    pub fn ecdsa_p256_verify(&self, public_key: &[u8; 65], message: &[u8], signature: &[u8; 64]) -> Result<(), Error>;
    pub fn ecdsa_p256_generate(&self, drbg: &mut Drbg) -> Result<EcdsaP256PrivateKey, Error>;
    pub fn ecdsa_p256_import(&self, d: &[u8; 32], drbg: &mut Drbg) -> Result<EcdsaP256PrivateKey, Error>;
}
impl EcdhP256PrivateKey { pub fn ecdh_shared_secret(self, peer_public_key: &[u8; 65]) -> Result<EcdhP256SharedSecret, Error>; }
impl EcdsaP256PrivateKey {
    pub fn ecdsa_sign(&self, drbg: &mut Drbg, message: &[u8]) -> Result<[u8; 64], Error>;
    pub fn ecdsa_public_key(&self) -> Result<[u8; 65], Error>;
}
```

- Each wrapper calls the C function of the same service. The key types own a handle and free it when dropped. `EcdhP256SharedSecret` and `EcdhP384SharedSecret` are self-wiping secrets of `oxicrypt/src/secret.rs`.
- Code 22 from verification is `Error::SignatureInvalid`, and for ECDSA it means only a signature that does not verify. An invalid key or a malformed signature is `Error::InvalidInput`.
- Conversion between a raw signature and the DER `ECDSA-Sig-Value` is two functions per curve that call no C function. They are outside the module and hold no secret. `ecdsa_p256_signature_from_der(der: &[u8]) -> Result<[u8; 64], Error>` accepts only the shortest encoding of a sequence of two non-negative integers, each of at most 32 bytes of value, with nothing after it, and returns `Error::InvalidInput` for anything else. `ecdsa_p256_signature_to_der(raw: &[u8; 64]) -> Vec<u8>` gives that encoding.
- Code 35 is `Error::RbgOutputRejected`.
- The deprecated C functions have no wrapper (Rulings).

## States and transitions

| State | Event | Result |
|---|---|---|
| Not initialised, or self-tests running on another thread | any service of the family | `NotOperational`; nothing computed or written |
| Self-tests running, on the thread that runs them | a self-test or a testing interface | runs |
| Operational | key generation, import, signing, shared secret, verification | the service runs; its result is released after the final state check |
| Operational | a generated or imported pair fails validation of its own `Q` or its pairwise test | the pair is wiped; `ConditionalTestFailed`; the module enters the error state |
| Operational | signing gets a zero `r` or `s` from each of eight draws of `k` | `ConditionalTestFailed`; the module enters the error state |
| Operational, another thread enters the error state during a call | the final state check of that call | `NotOperational`; the result it held is wiped; no key, signature, `Z` or verdict is released |
| Error | any service of the family | `NotOperational` |
| Any | `oxi_ecdh_p256_private_key_free`, `oxi_ecdsa_p256_private_key_free`, drop of a key or of `Z` | the contents are wiped |
| ECDH key held | the shared-secret call returns, with any result | the key is destroyed |

## Failure paths

"Untouched" is said of the caller's output buffers and of `*out`. An ECDH key handle that the shared-secret call has found to be one is destroyed on every row that call can reach, the first row included when the NULL is in another argument. One exception follows from that: on those rows the shared-secret call does not write its output buffer, but where the buffer overlaps `*key` or the handle, the bytes it shares with them change when `*key` becomes NULL and the handle is wiped and freed.

| Failure | Caller's data | Result |
|---|---|---|
| NULL pointer where one is required | untouched | `NullPointer = 10` |
| A key handle of another kind | untouched; the handle is left alone | `InvalidInput = 5` |
| Message length above `SIZE_MAX / 2`, or overlapping ranges | untouched, with the exception above for an output of the shared-secret call that overlaps `*key` or the handle | `InvalidInput = 5` |
| Module not operational | untouched | `NotOperational = 1` |
| Profile does not admit the curve, or the DRBG | untouched | `AlgorithmRestricted = 6` |
| DRBG handle inherited from another process | untouched | `InvalidInput = 5` |
| DRBG handle in use | untouched | `Busy = 32` |
| DRBG below 128 bits for P-256 or 192 for P-384 | untouched | `RbgTooWeak = 31` |
| DRBG not instantiated, its reseed finds the source busy, or its reseed fails | untouched; a pair being made is wiped; in the third case the module is in its error state | `Uninstantiated = 8`, `Busy = 32`, `EntropyUnavailable = 33` |
| The sampler rejects 64 draws, for `d`, for `k`, or for the `k` of a pairwise test | untouched; a pair being made is wiped | `RbgOutputRejected = 35`; Rust `Error::Rbg(RbgError::OutputRejected)` |
| Signing meets a zero `r` or `s` on 8 draws | untouched | `ConditionalTestFailed = 3`; the module is in its error state |
| Peer public key fails full validation | untouched; the ECDH key is destroyed | `InvalidInput = 5` |
| `d·Q` is the identity | untouched; the ECDH key is destroyed | `InvalidInput = 5` |
| Signing: the message is longer than the hash admits | untouched | `InvalidInput = 5` |
| Verification: public key fails full validation, `r` or `s` is out of range, or the hash refuses the message | n/a | `InvalidInput = 5`; Rust `SignatureError::Module(Error::InvalidInput)` |
| Verification: the signature does not verify | n/a | `TagMismatch = 22`; Rust `SignatureError::Mismatch` |
| Import: `d` is 0 or at least `n` | `*out` untouched | `InvalidInput = 5` |
| Generated or imported pair fails validation or its pairwise test | outputs untouched; the pair is wiped | `ConditionalTestFailed = 3`; the module is in its error state |
| Memory for a handle or for staging cannot be had | untouched | `Internal = 255` |
| The module fails during the call | anything already written is zeroed | `NotOperational = 1` |
| A deprecated function that computes nothing | untouched | `AlgorithmRestricted = 6` |

## Numbers

| Number | Value | Derivation | Load it is sized for |
|---|---|---|---|
| Private key and `Z`, P-256 and P-384 | 32 and 48 bytes | byte length of `n` and of `p` | n/a |
| Public key | 65 and 97 bytes | SEC 1 §2.3.3, RFC 8446 §4.2.8.2 | the TLS key share |
| Raw signature | 64 and 96 bytes | two integers at the byte length of `n` | n/a |
| Generator strength | 128 and 192 bits | SP 800-56A Rev. 3 §5.6.1.2.2 step 2, SP 800-57 Part 1 Table 2 | n/a |
| Sampler draws | at most 64 | a draw is rejected with probability below 2^−32 on P-256 and 2^−190 on P-384, so 64 rejections do not occur with a working generator | a failed generator ends the call |
| Signing draws of `k` | at most 8 | a zero `r` or `s` has probability about 2^−255 per draw | arithmetic that has failed stops the module |
| Message length, SHA-256 and SHA-384 | as `prd/hash-and-hmac.md` gives | the hash's own bound | the hash refuses, once |
| Cost of `n·Q` | a shared secret takes 259.54 µs on P-256 and 1.1065 ms on P-384, against 158.27 µs and 701.66 µs on the base commit of the build that adds it; a verification takes 461.88 µs and 1.8994 ms, against 337.00 µs and 1.4621 ms | one multiplication by a public constant per validation; the figures are of the whole operation, from the benches for shared secret and verification | every ECDH call and every verification |

## Platform behaviour relied on

| Behaviour | Confirmed by |
|---|---|
| A wipe through `oxicrypt_zeroize` is not removed by the compiler | `prd/module.md`, and the tests of `oxicrypt-zeroize` |
| Moving a value of a type that wipes on drop can leave a copy the wipe does not reach | stated limit of `oxicrypt/src/secret.rs`; inside the module, secrets are built in place and passed by reference, except a value a function hands to its caller. ECDH copies a key object and `Z` into the answer, and the value they were copied from is wiped when it drops. An ECDSA key object and a sampled scalar are moved, which can leave such a copy |
| `core::hint::black_box` asks the compiler to add no branch and guarantees none | `prd/module.md`; the timing tool measures the multiplication and the inversion on each release target that has a hosted runner |
| The allocator returns NULL when memory cannot be had | `prd/aes.md`, the handle constructor |

## Parity with the existing surface

"Outside reach" says whether another crate can call the function only as this document allows. The "Shared check order" column is the order of `prd/drbg.md` and applies to C functions.

| Function | Pointer and length checks | Shared check order | Approved-service gate first | Full validation of keys | Final state check | Output zeroized or untouched on failure | Intermediates zeroized | No secret by value | Outside reach | Error order documented | Rust counterpart | Disposition |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `compute_shared_secret_p256`, `compute_shared_secret_p384` | n/a | n/a | Y | N | N | Y | N | N | Y | N | n/a | in scope |
| `compute_shared_secret_p256_internal`, `compute_shared_secret_p384_internal` | n/a | n/a | n/a | N | N | Y | N | N | N | N | n/a | in scope, testing interface |
| `generate_keypair_p256`, `generate_keypair_p384` | n/a | n/a | Y | N | Y | Y | N | N | Y | N | n/a | in scope |
| `generate_keypair_p256_internal`, `generate_keypair_p384_internal` | n/a | n/a | n/a | N | Y | Y | N | N | N | N | n/a | in scope, removed |
| `self_test`, `self_test_p384` (`oxicrypt-ecdh`) | n/a | n/a | n/a | n/a | n/a | n/a | N | n/a | Y | Y | n/a | in scope |
| `corrupt_next_pk`, `disarm` (`oxicrypt-ecdh`, `oxicrypt-ecdsa`) | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | out of scope: test seam, compiled only for the crate's own tests and under `fault-injection` |
| `fail_own_key_validation`, `reject_draws`, `fail_after_shared_secret`, `fail_self_test`, `wiped_by` (`oxicrypt-ecdh`) | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | out of scope: test seam, compiled only for the crate's own tests and under `fault-injection` |
| `fail_after_verification`, `fail_self_test` (`oxicrypt-ecdsa`) | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | out of scope: test seam, compiled only for the crate's own tests and under `fault-injection` |
| `verify` (`p256_ecdsa`) | n/a | n/a | Y | N | N | n/a | Y | n/a | Y | N | n/a | in scope |
| `verify` (`p384_ecdsa`) | n/a | n/a | Y | N | N | n/a | N | n/a | Y | N | n/a | in scope |
| `generate` (`EcdsaP256PrivateKey`, `EcdsaP384PrivateKey`) | n/a | n/a | Y | N | Y | Y | N | Y | Y | N | n/a | in scope |
| `from_bytes` (`EcdsaP256PrivateKey`, `EcdsaP384PrivateKey`) | n/a | n/a | Y | N | N | Y | N | Y | Y | N | n/a | in scope |
| `sign_sha256`, `sign_sha384` | n/a | n/a | Y | n/a | N | Y | N | Y | Y | N | n/a | in scope |
| `public_key` | n/a | n/a | n/a | n/a | Y | n/a | n/a | Y | Y | Y | n/a | consistent |
| `private_scalar` | n/a | n/a | n/a | n/a | n/a | n/a | n/a | N | N | Y | n/a | in scope, testing interface |
| `derive_public_key`, `sign_with_k` | n/a | n/a | Y | N | N | Y | N | N | N | N | n/a | in scope, testing interface; `derive_public_key` from the signing build |
| `derive_public_key_internal`, `sign_with_k_internal` | n/a | n/a | N | N | N | Y | N | N | N | N | n/a | in scope, merged into the testing interface without the suffix |
| `verify_internal` | n/a | n/a | N | N | N | n/a | N | n/a | N | N | n/a | in scope, testing interface |
| `self_test` (`p256_ecdsa`, `p384_ecdsa`) | n/a | n/a | n/a | n/a | n/a | n/a | N | n/a | Y | N | n/a | in scope |
| `sample_scalar_internal` | n/a | n/a | n/a | n/a | n/a | Y | N | N | N | N | n/a | in scope, replaced by a sampler private to the crate |
| `generate_p256_internal`, `generate_p384_internal` | n/a | n/a | n/a | N | N | Y | N | N | N | N | n/a | in scope, removed |
| `sign`, `verify`, `keygen` (`p384_stub`) | n/a | n/a | Y | n/a | n/a | n/a | n/a | n/a | N | N | n/a | in scope, removed |
| `from_bytes`, `to_bytes`, `add`, `sub`, `neg`, `mul`, `square`, `invert`, `ct_eq`, `is_zero`, `conditional_select` (field types) | n/a | n/a | n/a | n/a | n/a | n/a | N | N | N | N | n/a | in scope, private to the crate |
| `from_bytes`, `from_bytes_reduced`, `to_bytes`, `add`, `sub`, `neg`, `mul`, `square`, `invert`, `ct_eq`, `is_zero`, `conditional_select` (scalar types) | n/a | n/a | n/a | n/a | n/a | n/a | N | N | N | N | n/a | in scope, private to the crate; `invert` also a testing interface as `scalar_invert` |
| `identity`, `generator`, `is_identity`, `to_affine`, `double`, `add_mixed`, `conditional_select`, `is_on_curve_affine` (point types) | n/a | n/a | n/a | n/a | n/a | n/a | N | N | N | N | n/a | in scope, private to the crate |
| `mul` (point types) | n/a | n/a | n/a | n/a | n/a | n/a | N | N | N | N | n/a | in scope, private to the crate; measured through the testing interface `scalar_mul` |
| `from_sec1_uncompressed_validated` | n/a | n/a | N | N | n/a | n/a | n/a | n/a | N | N | n/a | in scope, private to the crate |
| `scalar_mul`, `scalar_invert`, `validate_public_key`, new | n/a | n/a | n/a | n/a | n/a | n/a | Y | Y | Y | Y | n/a | consistent, testing interfaces |
| `as_bytes` (`SharedSecretP256`, `SharedSecretP384`), new | n/a | n/a | n/a | n/a | n/a | n/a | n/a | Y | Y | Y | n/a | consistent |
| `oxi_ecdh_p256_compute_shared_secret`, `oxi_ecdh_p384_compute_shared_secret` | Y | N | Y | N | Y | Y | N | N | n/a | N | N | in scope: refuses until ABI 5, no wrapper |
| `oxi_ecdh_p256_generate_keypair`, `oxi_ecdh_p384_generate_keypair` | Y | N | N | N | Y | Y | N | N | n/a | N | N | in scope: refuses until ABI 5, no wrapper |
| `oxi_ecdsa_p256_sign_with_k`, `oxi_ecdsa_p384_sign_with_k` | Y | N | Y | n/a | Y | Y | N | N | n/a | N | N | in scope: refuses until ABI 5, no wrapper |
| `oxi_ecdsa_p256_verify`, `oxi_ecdsa_p384_verify` | Y | N | Y | N | N | n/a | N | n/a | n/a | N | N | in scope |
| `oxi_ecdsa_p256_derive_public_key`, `oxi_ecdsa_p384_derive_public_key` | Y | N | Y | N | Y | Y | N | N | n/a | N | N | in scope: refuses from the signing build until ABI 5, no wrapper |
| `oxi_ecdsa_p256_private_key_new_generate`, `oxi_ecdsa_p384_private_key_new_generate` | Y | N | N | N | N | Y | N | Y | n/a | N | N | in scope: deprecated, replaced by the `_rbg` form, no wrapper |
| `oxi_ecdsa_p256_private_key_sign_sha256`, `oxi_ecdsa_p384_private_key_sign_sha384` | Y | N | N | n/a | Y | Y | N | Y | n/a | N | N | in scope: deprecated, replaced by the `_rbg` form, no wrapper |
| `oxi_ecdsa_p256_private_key_public_key`, `oxi_ecdsa_p384_private_key_public_key` | Y | N | n/a | n/a | Y | Y | n/a | Y | n/a | N | N | in scope |
| `oxi_ecdsa_p256_private_key_free`, `oxi_ecdsa_p384_private_key_free` | Y | n/a | n/a | n/a | n/a | n/a | N | n/a | n/a | Y | N | in scope |
| `oxi_ecdh_p256_private_key_new_generate_rbg`, `oxi_ecdh_p384_private_key_new_generate_rbg`, new | Y | Y | Y | Y | Y | Y | Y | Y | n/a | Y | Y | consistent |
| `oxi_ecdh_p256_private_key_shared_secret`, `oxi_ecdh_p384_private_key_shared_secret`, new | Y | Y | Y | Y | Y | Y | Y | Y | n/a | Y | Y | consistent |
| `oxi_ecdh_p256_private_key_free`, `oxi_ecdh_p384_private_key_free`, new | Y | n/a | n/a | n/a | n/a | n/a | Y | n/a | n/a | Y | Y | consistent |
| `oxi_ecdsa_p256_private_key_new_generate_rbg`, `oxi_ecdsa_p384_private_key_new_generate_rbg`, new | Y | Y | Y | Y | Y | Y | Y | Y | n/a | Y | Y | consistent |
| `oxi_ecdsa_p256_private_key_new_import_rbg`, `oxi_ecdsa_p384_private_key_new_import_rbg`, new | Y | Y | Y | Y | Y | Y | Y | Y | n/a | Y | Y | consistent |
| `oxi_ecdsa_p256_private_key_sign_sha256_rbg`, `oxi_ecdsa_p384_private_key_sign_sha384_rbg`, new | Y | Y | Y | n/a | Y | Y | Y | Y | n/a | Y | Y | consistent |
| `ecdh_p256_generate`, `ecdh_p384_generate`, `ecdh_shared_secret`, `ecdsa_p256_verify`, `ecdsa_p384_verify`, `ecdsa_p256_generate`, `ecdsa_p384_generate`, `ecdsa_p256_import`, `ecdsa_p384_import`, `ecdsa_sign`, `ecdsa_public_key`, `ecdsa_p256_signature_from_der`, `ecdsa_p384_signature_from_der`, `ecdsa_p256_signature_to_der`, `ecdsa_p384_signature_to_der`, new | n/a | n/a | n/a | n/a | n/a | Y | Y | Y | n/a | Y | n/a | consistent |

## Memory safety and verification

| Check | Target | What it shows | Disposition |
|---|---|---|---|
| `SAFETY` comments | `crates/oxicrypt-ffi/src/ecc.rs`, the `oxi_ecdh_*` and `oxi_ecdsa_*` functions of `lib.rs`, the `ecdh_*` and `ecdsa_*` wrappers of `oxicrypt/src/ops.rs`; `oxicrypt-ecdh` and `oxicrypt-ecdsa` hold no `unsafe` | every unsafe block states why its contract holds, and `clippy::undocumented_unsafe_blocks` reports none | in scope |
| Kani | the pointer, length and overlap checks of every function of `ecc.rs`, through `span` and `accepted`; the pointer and length checks of the two verification functions of `lib.rs`, through `signed_message_ranges`; the writes of `write_all`; the handle check of the two key types | the checks accept no range outside the stated ones, for any pointer and any length up to `SIZE_MAX`; `write_all` writes only the bytes it is given, for three buffers of up to 16 bytes each; a handle of another kind is refused | in scope |
| Fuzzing | `crates/oxicrypt-ffi/fuzz/fuzz_targets/ecc_handles.rs` (added by this feature), over every `oxi_ecdh_*` and `oxi_ecdsa_*` function | no crash, no out-of-bounds access, every return a documented code, an ECDH key unusable after its one call | in scope |
| Miri | the unit tests of `oxicrypt-ecdsa` and `oxicrypt-ecdh`, and the `ecc` test module of `oxicrypt-ffi`; not the tests and cases that `scripts/run-miri.sh` leaves out, because they end in the error state or because they cost too much under Miri. A test that runs makes fewer calls under Miri where its body says so, for the same cost | no undefined behaviour on the paths the tests run, the drop-and-wipe of every key type included | in scope |

## Comments

Every source file this change touches meets the **Comments** rules of `AGENTS.md` when the change lands, over the whole file and not only its changed lines. A comment that is none of the kinds those rules list is removed. A comment that claims a property is backed by a test that fails without it, says that the property is unproven, or is removed.

## Security Policy

Each statement names the clause it answers.

- **The key agreement claim.** The approved-service rows read KAS-ECC-SSC, Ephemeral Unified Model, of the Diffie-Hellman variety, on P-256 and P-384, and say that it is CAVP-tested (IG D.F Scenario 2 and Additional Comment 12). They do not describe the service as the §5.7.1.2 primitive, which IG 2.4.B treats as a component.
- **The establishment method** is listed under AS09.10 (IG D.F Additional Comment 2, IG D.A Additional Comment 3).
- **ECDH key generation and ECDSA import** each have a service row (IG 2.4.C). Deriving a public key from a raw private key is not a service.
- **Full validation** is described with its four checks, the `n·Q` step among them, for the peer key, the verifier's key, and the module's own generated and imported keys (SP 800-56A Rev. 3 §5.6.2.3.3, §5.6.2.1.3). The sentence that the order check is not needed is removed.
- **The module obtains every assurance itself** (IG D.F Additional Comment 5).
- **Ephemeral keys.** An ECDH private key never leaves the module, serves one shared-secret computation and is destroyed by it (SP 800-56A Rev. 3 §5.6.3.3). The sentence that an ECDH caller derives a public key through an ECDSA function is removed, and so is the description of a test that uses ECDSA keys for key agreement.
- **`Z`.** It is a CSP and, for entry and output, a key (IG 9.5.A). The caller gives it only to an approved key derivation and destroys it (SP 800-56A Rev. 3 §5.8, IG 2.4.C). The words "not a key" are removed.
- **Signing under a caller's `k`** is not a service. Until ABI 5 the C functions for it, for raw-key ECDH and for deriving a public key are listed as declared and refusing (IG 2.4.C Additional Comment 3). `oxicrypt-ecdsa` and `oxicrypt-ecdh` join the list of crates whose `testing-interfaces` feature is excluded from the validated configuration.
- **The hash of each ECDSA row** is named: SHA-256 with P-256, SHA-384 with P-384 (FIPS 186-5 §6.1.1).
- **The indicator** of each service of the family is its success return together with the module state. A verification that returns the mismatch code ran as an approved service and found the signature invalid (IG 2.4.C Additional Comment 5).
- **A failed pairwise test on import** enters the error state (ISO/IEC 19790 §7.10.1). The policy says that the test is the module's own conditional test (IG 10.3.A Additional Comment 1).
- **The import test and SP 800-89.** The test shows that the imported pair is consistent. An owner who needs assurance of possession signs its own assurance message with the signing service and records the time (SP 800-89 §6.3).
- **How `d` and `k` are made** from DRBG output, by the sampler of SP 800-56A Rev. 3 §5.6.1.2.2 (IG D.H Additional Comment 2).
- **Strengths.** 128 bits for P-256 and 192 for P-384, in the security-function and SSP tables, with the caveat of IG D.B for a key of greater strength.
- **SSP rows** for the ECDH and ECDSA private keys, `k`, `Z`, the module's public keys and the peer's, on both curves, with strength, generation, output method and related SSPs (SP 800-140B Rev. 1). A public key is a PSP.
- **Zeroization.** The statement that the candidate scalar and its limbs are not wiped is removed. The destruction of temporary values is attributed to SP 800-56A Rev. 3 and FIPS 186-5, and AS09.32 is not cited as binding at Level 1 (ISO/IEC 19790 §7.9.7).
- **Result codes.** The text for code 22 says what it means for ECDSA, code 35 is added, and code 3 is said to cover eight zero results in signing, with the error state (ISO/IEC 19790 §7.10.1).
- **The arithmetic** is described as private to its crate, offering no function to a caller.

## This revision

This is the first document for the family. It is delivered by two builds, and each acceptance criterion in `ISA.md` names its build.

**The TLS build** delivers what a TLS 1.2 or 1.3 handshake uses:

- The arithmetic types without `Copy`, `Clone` or a printing `Debug`, wiped on drop; the arithmetic, the decoder and the sampler made private to `oxicrypt-ecdsa`, with the ECDH implementation moved beside them and re-exported by `oxicrypt-ecdh`; `p384_stub` deleted.
- The sampler in its printed form, the 64-draw bound kept, and `RbgError::OutputRejected`, code 35, in place of `InvalidInput = 5` on exhaustion. The pinned key-generation test changes with it.
- Full validation with the `n·Q` step, in the decoder that ECDH and ECDSA share.
- ECDH: the key and shared-secret types, generation with validation of its own `Q`, the consuming shared-secret call, the final state check, the wipes, the pairwise comparison through `ct_eq`, the two handle functions and the free function per curve in C, and their wrappers.
- ECDSA verification: the Rust return type `Result<(), SignatureError>`, the codes 5 and 22, the final state check before any answer in Rust and in C, the two wrappers, and the DER conversion, which a TLS signature needs.
- `testing-interfaces` in both crates, with the harness, the timing tool, the benches, the examples and the playground moved to the interfaces above. The harness generates its ECDH keys with the ECDH service. `derive_public_key` on both curves stays outside `testing-interfaces` until the signing build, because the C function of that name calls it.
- The six deprecated C functions that refuse, and the deprecation mark on the two `derive_public_key` functions. The C tests `test_pct_failure_code_ecdh.c` and `test_typed_handle_fork_refusal_ecdh.c`, and the Rust tests `ecdh_pct_failure_returns_3_then_1` and `ecdh_pct_failure_under_the_all_families_arm` of `pq_tests.rs` that a CI step names, move to the handle functions.
- The four checks of **Memory safety and verification** for the functions the build adds.

**The build after it** delivers signing, key generation and import for ECDSA: the wipes in signing, the signing loop and its error state, the order of checks in import and signing, the P-384 self-test vector, import with its error state, the new handle form, the three `_rbg` functions and the import function in C, the refusal of the two `derive_public_key` functions in C and the move of the Rust ones under `testing-interfaces`, their wrappers, and the four checks for those functions.

What breaks, in the release that carries the TLS build:

- Rust: `generate_keypair_p256` returns a key object, and `compute_shared_secret_p256` takes one and returns `SharedSecretP256`. `verify` returns `Result<(), SignatureError>` where it returned `Result<bool, Error>`: a program that read `is_ok()` as "valid" was wrong before and is right after. `private_scalar`, `sign_with_k` and the `_internal` functions are not reachable without `testing-interfaces`, and `derive_public_key` joins them in the release that carries the signing build, and the arithmetic is not reachable from another crate in any build. `EcdsaP256PrivateKey` is not `Clone`. `RbgError` has a new variant, which a `match` outside the workspace that names every variant must add.
- C, inside ABI 4: `oxi_ecdh_p256_generate_keypair`, `oxi_ecdh_p256_compute_shared_secret`, `oxi_ecdsa_p256_sign_with_k` and their P-384 forms return `AlgorithmRestricted = 6`. `oxi_ecdsa_p256_derive_public_key` and its P-384 form do so in the release that carries the signing build. `oxi_ecdsa_p256_verify` returns `InvalidInput = 5` for an invalid key or a malformed signature, where it returned `TagMismatch = 22`. Sampler exhaustion returns 35. `CHANGELOG.md` states each as breaking.
- `prd/drbg.md` said that a C program on the typed handles keeps working on ABI 4. The pull request that adds this document amends that sentence: the two raw-key ECDH key generators take a typed handle and refuse.
- The ABI number stays 4. New functions and the line for code 35 are added at the end of `abi/v4.txt`. The deprecated functions go at the ABI 5 cutover, and the build adds to `ROADMAP.md` those it does not list.

## Rulings

**What the documents leave open**

- When `derive_public_key` refuses in C: from the signing build, not the TLS build. Its replacement is import followed by the handle's public-key function, and import arrives with the signing build. A release falls between the two builds, and a release does not refuse a function that has no replacement.
- How a test observes a wipe: by a counter the wipe routine keeps under `fault-injection`. Both crates forbid `unsafe`, so a test cannot read storage after a drop. That the wipe writes zeros and is not removed by the compiler is the property `oxicrypt-zeroize` tests, which **Platform behaviour relied on** names.
- The `n·Q` step: it is computed on both curves, and its cost is measured in the build. SEC 1 prints that the step can be skipped for cofactor 1; computing it is what SP 800-56A prints, and a reviewer does not have to accept an equivalence argument.
- The ECDH private key: it stays in a key object that the shared-secret call consumes on every path, and `Z` is returned in a self-wiping type. That is the form in which one use and destruction after use do not depend on the caller within one process. After a `fork` the child holds a copy of a key that was not used, and the library does not detect it: using the key in one process only, and freeing the copy in the other, is the caller's to do. Keeping `Z` inside the module and handing it straight to a key derivation is a later step.
- The ECDH claim: ephemeral only, as KAS-ECC-SSC. No ECDH key import, no CDH component and no full scheme, because TLS needs none of them and each would add static keys or a second claim.
- Key pairs and their tests: no function reachable in the validated build returns a key pair without its consistency test. `sign_with_k` and the `_internal` functions are testing interfaces, and `p384_stub` is deleted, because each was a way round the test or round the module's own `k`. The means: the arithmetic and the sampler are private to one crate, which also holds the ECDH implementation, because Rust has no privacy between two crates.
- `private_scalar` and `Clone`: both leave the ECDSA key types. `private_scalar` goes because a readable private key lets a signature key serve key establishment, and `Clone` because each copy is one more place the key lives. The harness, the benches and the playground generate ECDH keys with the ECDH service.
- Import: it keeps its sign-and-verify test and enters the error state when the test fails, because a failed conditional test is a self-test failure. The C import function arrives in the build after the TLS build.
- Hash pairings: only SHA-256 with P-256 and SHA-384 with P-384, with no digest input and no deterministic ECDSA, because each further pairing is a further tested combination and the digest input is a component. Signatures under other pairings cannot be verified, and that is accepted. If testing against real servers shows one, verification with stronger hashes is an amendment to this document.
- Encodings: raw signatures and uncompressed points in the module, and DER conversion in the `oxicrypt` crate outside it, because parsing DER handles no secret and need not be inside. No compressed points.
- Verification codes: `InvalidInput` for an invalid key or a malformed signature and `TagMismatch` for a failed signature, after the final state check, because the first is an input that did not decode and the second is a comparison that ran.
- The sampler: it is written as SP 800-56A prints it, in the TLS build, because returning the draw itself is not an equivalent process. The bounded loop stays, and exhaustion returns an existing code if one fits and a new code only if none does.
- ECDH services: one per curve, because the IG counts key generation and validation as parts of the shared-secret computation.
- `RbgOutputRejected = 35`: a new code for a sampler that has used all its draws, because no existing code fits. `EntropyUnavailable = 33` also promises the error state, `InvalidInput = 5` blames the caller's arguments, and `Internal = 255` also means memory that could not be had. The module stays operational, because the caller is told and can stop using that generator, and a failed DRBG has its own codes.
- `private_scalar` as a testing interface: ACVP key generation reports `d`, so the accessor remains under `testing-interfaces`, which the validated library does not contain.
- `corrupt_next_pk`, `disarm`, `fail_own_key_validation`, `reject_draws`, `fail_after_shared_secret`, `fail_self_test`, `wiped_by`, `fail_after_verification` (at merge): test seams, compiled only for the crate's own tests and under the `fault-injection` feature, and absent from a default build; they offer no service and take no part in the checks of this table.
- `oxi_ecdh_p256_generate_keypair`, `oxi_ecdh_p256_compute_shared_secret`, `oxi_ecdsa_p256_sign_with_k` and their P-384 forms: they refuse until ABI 5 and are not left working, because a working one would keep static ECDH keys, exported private keys and a caller's `k` among the module's services. A C program that calls one still links and gets the refusal at run time.
- The signing loop: it draws again only for a zero `r` or `s`, because a refusal by the hash or the generator is not cured by another draw.
- RSA and Ed25519 import: they keep refusing a failed test without the error state, because those crates are outside this document's scope. Their own reviews settle it before the module is submitted.
- Deriving a public key from a raw private key: it is a testing interface, and its two C functions refuse until ABI 5, because it is import without the test that import keeps.
- Eight zero results in signing: the module enters the error state and returns `ConditionalTestFailed`, because they do not come from working arithmetic. This is a conditional test of the module's own, which ISO/IEC 19790 §7.10.1 allows it to add.
- Self-tests on both curves: each curve keeps its ECDH known-answer test and its signing and verification tests, where the IG asks for one curve, because the two curves have separate arithmetic.
- No validated public-key object: verification validates the key on every call, because a TLS handshake verifies one signature under each key. If the measured cost of `n·Q` calls for it, the object is an amendment to this document.
- Deprecated C functions and the `oxicrypt` crate: none has a wrapper, because each is replaced by a function that has one or is retired.

## Open risks

| # | Risk | Probe that settles it |
|---|---|---|
| R1 | Output of `Z` in plaintext needs two independent internal actions (ISO/IEC 19790 §7.9.5), and the Security Policy does not yet say which actions the module takes for any service that outputs a key. | The policy statement for the whole module, which **Out of scope** names; a laboratory's reading of it. |
| R3 | The arithmetic types lose `Copy`. The constant-time result of the multiplication and the inversion was measured on the earlier types. | The timing tool's six elliptic-curve targets on each release target that has a hosted runner, in the TLS build. |
| R5 | Key generation by the sampler needs a vendor-affirmed key-generation claim for SP 800-133 Rev. 2 §4 (IG D.H, `NIST.CMVP.CKG-guidance-SP800-140Br1`). Whether one entry serves every key pair the module generates from DRBG output is open. | A laboratory's reading of that guidance. |
| R6 | The Security Policy's key-agreement rows may differ from the CMVP's guidance on how a key agreement is annotated (`NIST.CMVP.KAS-guidance-SP800-140Br1`). | Read the policy rows against it. |
| R7 | A signature made with another hash for the curve cannot be verified. | Accepted by ruling; a TLS peer that offers only such a pairing fails the handshake. |

## Out of scope

- The two independent internal actions for outputting a plaintext critical security parameter (IG 9.5.A). It concerns every service that outputs a key, `prd/key-derivation-approved-services.md` leaves it out for the same reason, and `docs/design/rust-bindings.md` gives it to the Security Policy.
- Keeping `Z` inside the module (Rulings).
- Deterministic ECDSA, digest input, other hash pairings, compressed points and static ECDH keys (Rulings).
- RSA and Ed25519 import, and DH-3072, which have their own reviews.
- X25519, Ed25519 and the connection of this family to a TLS library.
- Removal of the deprecated C functions, which is the ABI 5 cutover of `ROADMAP.md`.
