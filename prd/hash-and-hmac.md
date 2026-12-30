# The module offers SHA-2, SHA-3, SHAKE and HMAC as approved services that write into caller storage, wipe their intermediates and refuse out-of-order calls, in Rust and in C

Status: approved, with its acceptance criteria in `ISA.md`, by the merge of the pull request that adds this file.

## Terms

- **Hash type.** One of `oxicrypt_sha::sha1::Sha1`, `sha224::Sha224`, `sha256::Sha256`, `sha384::Sha384`, `sha512::Sha512`, `sha512_t::Sha512_224`, `sha512_t::Sha512_256` and `sha3::Sha3<RATE, OUT>`.
- **Compression function.** The function that folds one block into a chaining value: the SHA-1 compression (64-byte block), the SHA-256 compression shared by SHA-224 and SHA-256 (64-byte block), and the SHA-512 compression shared by SHA-384, SHA-512, SHA-512/224 and SHA-512/256 (128-byte block). For SHA-3 and SHAKE the corresponding function is the Keccak-p[1600, 24] permutation, `oxicrypt_sha::keccak::keccak_f1600`.
- **Sponge.** `oxicrypt_sha::keccak::Sponge<RATE>`, the absorb, pad and squeeze construction over the permutation. `Sponge4<RATE>` runs four sponges of equal input length side by side.
- **Phase.** Where a sponge or SHAKE object is in its life: absorbing, squeezing, or refused. A refused object records why: a call out of order or past the length bound, or a state read that found the module outside `SelfTest` and `Operational`. A refused object has had its state zeroized and produces no output: an output call that returns `Result` returns an error, and a hidden one that returns nothing fills its output with zeros and puts the module in its error state.
- **Pairing.** One HMAC instantiation: HMAC with one hash function. The module has eleven.
- **Keyed state.** The inner and outer hash states of an `oxicrypt_hmac::Hmac` after the padded key has been absorbed.
- **Release check.** A fresh read of the module state made after the last computation of a call. On a refusal the call zeroizes every byte it has written to the caller and returns the error, so the caller's storage holds no output.
- **Length bound.** The largest message length, in bytes, a hash function accepts. A message one byte longer is refused.
- **Proof-token form.** A hidden function whose name ends in `_with` and which takes `&oxicrypt_module::SelfTestStarted`, the proof that the calling service already passed the module's state check.
- **By-value form.** A function that returns a digest, MAC or XOF output as an array in its return value.
- **Into form.** A function that writes a digest, MAC or XOF output into storage the caller passes.
- **Handle.** A heap allocation of `oxicrypt-ffi` that a C caller holds through an opaque pointer.
- **Family.** The 47 C functions of this document that compute a digest, a MAC or an XOF output: the 17 one-shot digest and HMAC functions and the 30 added here. The eight HMAC verification functions stand beside them and follow their rules.
- **Verification.** The check of a received MAC: the module computes the MAC of the message under the key and compares it with the received one. The computed MAC does not leave the module.
- **CAST.** A cryptographic algorithm self-test run at power-up.

- **Implementation, operation, dispatch site, probe, acceleration setting, validated configuration.** As `prd/module.md` defines them. The operations of this family that have more than one implementation are the SHA-256 compression, whose dispatch site is `sha256::compress256`, and the four-way permutation, whose dispatch site is `Sponge4::permute4`.

## Review scope

- `crates/oxicrypt-sha`
- `crates/oxicrypt-sha-accel`
- `crates/oxicrypt-keccak-accel`
- `crates/oxicrypt-hmac`
- `crates/oxicrypt-xof/src/lib.rs`
- `crates/oxicrypt-ffi/src/lib.rs`: `oxi_sha*`, `oxi_hmac_sha*`
- `crates/oxicrypt-ffi/include/oxicrypt.h`: `oxi_sha*`, `oxi_hmac_sha*`
- `oxicrypt/src/ops.rs`: `sha256`, `sha384`
- `crates/oxicrypt-ffi/src/hash.rs` (added by this feature)

`crates/oxicrypt-xof/src/lib.rs` holds SHAKE128 and SHAKE256, which are reviewed here, and the SP 800-185 functions (cSHAKE, KMAC, TupleHash, ParallelHash), which appear in the parity table and are out of scope under one ruling. The accelerated crates `oxicrypt-sha-accel` and `oxicrypt-keccak-accel` are reviewed here whole, with their dispatch sites in `oxicrypt-sha`. They are compiled into every build of the module and selected by the acceleration setting. `prd/module.md` specifies the setting, the rules every dispatch site, probe and self-test follows, the validated configuration and the testing of both executions; this document specifies what is this family's own and does not restate the rest.

## Standards

FIPS 180-4 and FIPS 198-1 print exponents on the line in the library text: "264" is 2^64, "2128" is 2^128 and "2B" is 2^B.

| Design call | Document and clause | Verbatim quote | What it decides |
|---|---|---|---|
| Which SHA-1 and SHA-2 functions need a CAST | `NIST.FIPS-140-3-IG` 10.3.A Resolution 2 | "if the module implements a SHS function (FIPS 180-4), the following shall be the minimal requirements for SHS algorithms: … a CAST for SHA-1 is required; … a CAST for SHA-256 is required; … a CAST for SHA-512 is required;" | SHA-1 keeps its CAST although its standalone digest is not a service, because the module still implements it inside HMAC-SHA-1. SHA-256 and SHA-512 each have one. The module runs more than this minimum: one per hash function. |
| A CAST per permutation implementation | `NIST.FIPS-140-3-IG` 10.3.A Resolution 3 | "If the module contains several Keccak-p permutation implementations, a CAST shall be performed for more than one implementation of the FIPS 202 or SP 800-185 functions so that each permutation implementation is self-tested separately." | The crates in Review scope hold more than one permutation implementation: `keccak_f1600`, which the SHA-3 and SHAKE CASTs run, and the four-way permutation of `oxicrypt-keccak-accel`, which no SHA-3 or SHAKE function reaches. Each implementation of the four-way permutation gets its own self-test, SHAKE128 known answers computed through `Sponge4` on that implementation. |
| A CAST for HMAC | `NIST.FIPS-140-3-IG` 10.3.A Resolution 4 | "if the module implements a HMAC function (FIPS 198-1), a CAST for HMAC is required and shall be performed with the HMAC function using at least one of the implemented underlying SHA-1, SHA-2, or SHA-3 algorithms." | One HMAC CAST is the minimum. The module runs eleven, one per pairing. |
| Key length in the HMAC CASTs | `NIST.FIPS-140-3-IG` 10.3.A GeneralNote5 | "Unless otherwise stated, CASTs shall be performed on algorithms and parameters (e.g., key sizes, curves, modes) that are used by an approved service (other than for self-testing)." | Each HMAC CAST uses a key the approved service accepts: 14 bytes, the shortest. |
| Smallest key in a CAST | `ISO.IEC.19790-2012` §7.10.3.2 | "An algorithm self-test shall [10.29] at a minimum use the smallest approved key length, modulus size, DSA prime, or curves as appropriate that is supported by the module." | The clause that fixes the 14-byte key of each HMAC CAST. |
| Message length in the HMAC CASTs | `NIST.FIPS-140-3-IG` 10.2.A Resolution 2 | "any keyed algorithm shall be tested with at least twice as much data, in bits, as the strength of the key" | The sentence is written for the integrity test of AS10.20. Its rule is applied to the HMAC CASTs as a rule 2 call: a 112-bit key is tested with at least 224 bits of message, 28 bytes. |
| What a hash or HMAC CAST compares | `ISO.IEC.19790-2012` §7.10.3.2 | "One-way functions: Input test vector(s) generate output which shall [10.31] be identical to expected output (e.g. hashing, keyed hashes, message authentication, RBG (fixed entropy vector), SSP agreement)." | Every hash, SHAKE and HMAC CAST compares the whole output with the expected output. No CAST compares a prefix. |
| Whether a higher algorithm's CAST stands in for the hash CAST | `NIST.FIPS-140-3-IG` 10.3.B Resolution | "It is acceptable for the cryptographic module not to perform a self-test on the embedded core cryptographic algorithm implementation if: … the higher cryptographic algorithm uses that implementation" | The exemption is permitted and not taken. Each hash function is a standalone service and has its own CAST. |
| Order of the CASTs | `ISO.IEC.19790-2012` §7.10.3.2 | "The conditional test shall [10.27] be performed prior to the first operational use of the cryptographic algorithm." | No clause orders one CAST before another beyond the two rows below. Running each hash CAST before every CAST whose algorithm uses that hash is a rule 2 call, applied to the algorithm list of the inventory. |
| A hash used to compare CAST results | `NIST.FIPS-140-3-IG` 10.3.A GeneralNote7 | "the hash function shall be separately self-tested prior to being used for this purpose." | A CAST that compares digests of its result runs after the CAST of that hash function. |
| The algorithm of the integrity test | `NIST.FIPS-140-3-IG` 10.2.A Background | "A cryptographic algorithm that is used to perform the approved integrity technique for the pre-operational software/firmware test shall [10.20] first pass the cryptographic algorithm self-test specified in 7.10.3.2." | The integrity group of the inventory runs first and holds the CASTs of the algorithms the integrity test uses. It is the one exception to the order rule of the algorithm list. |
| Accepted domains and tested domains | `NIST.FIPS-140-3-IG` C.B Resolution | "If there is an untested algorithm or subset of an approved algorithm, it would be listed as non-approved" | Each domain a service accepts (key lengths, message lengths, output lengths) equals the capability registered for algorithm testing, except where no ACVP test reaches. The registered capabilities, read from `NIST.ACVP.draft-ietf-acvp-sub-sha-01` §7.2, `NIST.ACVP.draft-ietf-acvp-sub-sha3-01` §7.2 and `NIST.ACVP.draft-ietf-acvp-sub-mac-01` §11.1: messages of 0 to 65,536 bits in whole bytes, and the large-data test at 1, 2, 4 and 8 GiB, for SHA-1, SHA-2 and SHA-3; for SHAKE, messages of 0 to 65,536 bits and outputs of 16 to 65,536 bits, in whole bytes; HMAC keys of 112 to 524,288 bits in whole bytes; the full MAC length only. An HMAC key is accepted only inside the registered range. Two accepted domains go beyond the widest test ACVP offers, and the Security Policy states both: message lengths between the tested ones, up to the length bounds, and SHAKE outputs of zero or one byte or of more than 8,192 bytes. Open risk R6 covers the sessions that exercise the registration. |
| Testing of SHA-3 and SHAKE | `NIST.FIPS-140-3-IG` C.C Resolution 2a | "Every implementation of each SHA-3 and SHAKE function shall be tested and validated on" | The same, for the six FIPS 202 functions. |
| Caller's duties for an HMAC key | `NIST.FIPS-140-3-IG` C.L Resolution C.1 to C.3 | "An HMAC key shall have a security strength that meets or exceeds the security strength required to protect the data over which the HMAC is computed. … The HMAC key shall be kept secret. … HMAC keys shall be generated as specified in SP 800-133." | The module checks a key's length, not its strength, secrecy or origin. The Security Policy gives the three rules to the operator. |
| The indicator of a service of several calls | `NIST.FIPS-140-3-IG` 2.4.C Resolution | "When a service consists of more than one API function, the service indicator can be provided by the API function that, when invoked, can determine whether the service is approved or not" | For a streaming object or handle the indicator is the success of the finalize or squeeze call. A constructor's or an update's success acknowledges the call only. |
| Minimum HMAC key | `NIST.FIPS-140-3-IG` C.D Additional Comment 1 | "In compliance with the transition requirements specified in SP 800-131A, any key for a … output HMAC or a truncated HMAC that possesses less than 112 bits of strength shall not be used in approved mode." | `Hmac::new` and every C HMAC function refuse a key under 14 bytes. |
| Minimum HMAC key, generation | `NIST.SP.800-131Ar2` §10 | "Keys less than 112 bits in length are disallowed for HMAC generation." | The same refusal, for generation and for verification: both take the key through the one constructor. |
| How a MAC is verified | `NIST.SP.800-107r1` §5.3.1 | "and then compares the verifier-generated MacTag with the received MacTag" | Verification computes the MAC with the code that generates one and compares the two. The standards set no rule for the comparison; it is made by the module's constant-time comparison (`prd/module.md`), and the computed MAC is never output. |
| What algorithm testing covers | `NIST.ACVP.draft-ietf-acvp-sub-mac-01` §6.2.5 | "ACVP server creates random sets of keys and messages for the IUT to process, then compares the IUT's result to the ACVP result." | ACVP tests HMAC generation and defines no verification test for HMAC. Verification runs the tested generation code and adds a comparison. Open risk R10 puts the reading to the laboratory. |
| Legacy HMAC verification with a short key | `NIST.SP.800-131Ar2` §10 | "The use of key lengths < 112 bits for HMAC verification is allowed for legacy use." | Permitted and not offered. The module has no service that accepts a key under 112 bits. |
| Legacy use needs its own conditions | `NIST.FIPS-140-3-IG` C.M Resolution 2 | "There is currently no scheduled transition for any of these legacy algorithms as these continue to be approved (or allowed) only for legacy purposes for verifying/decrypting already existing information in case the requirements given in this IG are satisfied." | A legacy verification service would be a second service with its own indicator and testing. None is added. |
| Keyed states are CSPs | `NIST.FIPS.198-1` §6 | "These stored intermediate values shall be treated and protected in the same manner as secret keys." | The keyed state of an `Hmac` is a CSP: never cloned, never printed, zeroized on drop, built in place in a C handle. |
| A key longer than a block | `NIST.FIPS.198-1` §3 | "When an application uses a K longer than B-bytes, then it shall first hash the K using H and then use the resultant L-byte string as the key K0" | `Hmac::new` accepts any key of 14 bytes or more. A key longer than B is hashed, and that digest is a CSP held in a zeroized local. |
| Truncated MACs | `NIST.FIPS.198-1` §5 | "When truncation is used, the λ leftmost bits of the output of the HMAC function shall be used as the MAC." | The module returns the full MAC only. A caller that truncates takes the leftmost bytes; the Security Policy states the rule. |
| Whether the module offers a truncated HMAC | `NIST.FIPS-140-3-IG` C.D Additional Comment 2 | "To be used in approved mode, the truncated HMAC shall receive a CAVP algorithm validation with the applicable truncated HMAC tested." | No truncated HMAC is a service of the module, so none needs its own validation. Verification accepts a received MAC of the full length and of no other. |
| Shortest truncation a caller may use | `NIST.FIPS-140-3-IG` C.D Additional Comment 4 | "it is the 32-bit requirement that will be enforced." | The Security Policy tells a caller that truncates to keep at least 32 bits. |
| Failed verifications | `NIST.FIPS-140-3-IG` C.L Resolution C.5 | "the HMAC key shall be changed to a new value before the number of failed MAC verifications reaches" | The table of that resolution is for truncated tags, and the module verifies the full MAC only. It counts no failures. The Security Policy gives the rule to the operator. |
| Message length, SHA-1 and SHA-2 | `NIST.FIPS.180-4` Announcement, item 3 | "When a message of any length less than 264 bits (for SHA-1, SHA-224 and SHA-256) or less than 2128 bits (for SHA-384, SHA-512, SHA-512/224 and SHA-512/256) is input to a hash algorithm, the result is an output called a message digest." | A message longer than the length bound produces no digest. The hash refuses it. |
| Message length, HMAC | `NIST.FIPS.198-1` §2.3 | "The length of text is n bits, where 0 ≤ n < 2B - 8B." | HMAC inherits the bound of its hash, less the one block the padded key occupies. |
| Message and output lengths, SHA-3 and SHAKE | `NIST.FIPS.202` §7 | "A conforming implementation of a SHA-3 function may restrict the set of supported bit lengths for messages. Similarly, a conforming implementation of a SHA-3 XOF may restrict the set of supported values for the output length." | Messages and outputs are whole bytes. The C functions cap one SHAKE output request. |
| SHA-1 outside signatures | `NIST.SP.800-131Ar2` §9 | "For non-digital-signature applications, the use of SHA-1 is acceptable for applications that do not require collision resistance." | The acceptability of a SHA-1 digest depends on the application, which the module cannot see. The standalone digest is refused; SHA-1 stays inside HMAC and key derivation, which do not rest on collision resistance. |
| SHA-1 inside HMAC | `NIST.SP.800-107r1` §4.1 | "SHA-1 does provide the 112 bits of preimage resistance that is needed to achieve the 112-bit security strength for HMAC." | HMAC-SHA-1 remains an approved service at full length, as do the key derivation functions built on it. |
| Approval depends on the service | `NIST.FIPS-140-3-IG` 2.4.C Resolution | "the SHA-1 function is an approved algorithm if it is used for an integrity check service, but it is not approved if it is used as part of a digital signature generation service." | A standalone SHA-1 service could not indicate approval without knowing its use. It is not offered. |
| A non-approved digest in the approved mode | `NIST.FIPS-140-3-IG` 2.4.A Resolution | "Non-approved security functions shall not be used in the approved mode of operation" | Standalone SHA-1 is refused in every profile and is not kept as a non-approved service. |
| The indicator | `NIST.FIPS-140-3-IG` 2.4.C Additional Comment 5 | "An API may be the approved security service (e.g., if a module is a cryptographic library), and in this case an indicator is required for each API call" | The success return of each one-shot, finalize, squeeze and verify function of this family is its indicator. A refused call returns an error and no output. A verify function that finds the two MACs unequal returns the mismatch result, which is an answer of the approved service and not a refusal. |
| SHAKE as a standalone function | `NIST.FIPS-140-3-IG` C.C Resolution 1 | "Outside of algorithm standards that are explicit in this regard (e.g., FIPS 186-5, SP 800-208, FIPS 203, FIPS 204, and FIPS 205), the SHAKE128 and SHAKE256 … functions shall only be used as standalone algorithms." | SHAKE128 and SHAKE256 are standalone services. The module builds no HMAC, DRBG or key derivation on them. |
| SHAKE is not a hash function | `NIST.FIPS.202` §7 | "SHAKE128 and SHAKE256 are approved XOFs, whose approved uses will be specified in NIST Special Publications. Although some of those uses may overlap with the uses of approved hash functions, the XOFs are not approved as hash functions" | No HMAC pairing uses SHAKE. The Security Policy tells a caller not to substitute SHAKE where a standard calls for a hash function. |
| SHAKE inside HMAC_DRBG | `NIST.FIPS-140-3-IG` C.K Additional Comment 7 | "Since SP 800-90Arev1 does not allow SHAKE128 or SHAKE256 within HMAC_DRBG, SHAKE is not permitted for signing the deterministic ECDSA message" | The same exclusion, for the DRBG. |
| Related outputs of an XOF | `NIST.FIPS.202` Appendix A.2 | "when two different output lengths are chosen for a common message, the two outputs are closely related: the longer output is an extension of the shorter output." | Successive squeezes return successive bytes of one output string. The Security Policy tells a caller that outputs of different lengths over one message are not independent. |
| No data output in the error state | `ISO.IEC.19790-2012` §7.3.3 | "be inhibited while performing manual entry, pre-operational self-tests, software/firmware loading and zeroisation; or when the cryptographic module is in an error state." | Every function that writes a digest, MAC or XOF output makes a release check. |
| No operation in the error state | `ISO.IEC.19790-2012` §7.10.1 | "The cryptographic module shall not [10.09] perform any cryptographic operations or output control and data via the control and data output interface while in an error state." | An object reached through the service interface makes a state check at the entry of every call but a `_free`, the absorbing calls included, and a release check in every call that writes output. Once the module is in its error state the object compresses and permutes nothing more and writes nothing. |
| Intermediates are zeroized | `ISO.IEC.19790-2012` §7.9.7 | "Temporarily stored SSPs and other stored values owned by the module should be zeroised when they are no longer needed for future use." | Block copies, message schedules, working variables, permutation scratch and serialization buffers are removed or zeroized. |
| Digests of secrets are CSPs | `ISO.IEC.19790-2012` §7.9.1 | "Hash values of passwords, RBG state information and intermediate key generation values shall [09.04] be considered as CSPs." | A digest or MAC is written into storage the caller owns and can zeroize, by the into forms. |
| Temporaries of the integrity test | `ISO.IEC.19790-2012` §7.5 | "generated during the integrity test of the … software or firmware shall [05.10] be zeroised from the module upon completion of the integrity test" | The hash code the integrity test runs leaves no unzeroized temporary. Because the clause is a "shall", the test's own two digest sites in `oxicrypt-integrity` move to the into forms in this change, as a stated exception to the list of families that move. |
| Intermediates of SLH-DSA | `NIST.FIPS.205` §3.1 | "implementations of SLH-DSA shall ensure that any local copies of the inputs and any potentially sensitive intermediate data are destroyed as soon as they are no longer needed." | SLH-DSA computes its secrets through the hash types, so the wipe is made inside the compression function, where every caller gets it. |
| Intermediates of ML-DSA | `NIST.FIPS.204` §3.6.3 | "implementations of ML-DSA shall ensure that any potentially sensitive intermediate data is destroyed as soon as it is no longer needed." | The same, for the sponge and the permutation scratch. |
| Intermediates of ML-KEM | `NIST.FIPS.203` §3.3 | "implementers shall ensure that intermediate data is destroyed as soon as it is no longer needed." | The same. |
| Intermediates of key derivation | `NIST.SP.800-56Cr2` §5.3 | "shall be destroyed (along with all other sensitive locally stored data) after its use." | The key derivation functions receive each MAC in zeroized storage through the into forms. |
| Self-test rows of the Security Policy | `NIST.SP.800-140Br1` §10 | "Provide the list of pre-operational and conditional self-tests with defined parameters and list conditions under which the tests are performed" | The Security Policy's self-test rows give each CAST's key length, message length and comparison. |

## User outcomes

**A Rust caller of the algorithm crates** hashes with a hash type and receives the digest in an array it owns: `finalize_into(self, &mut out)`. It computes a MAC the same way with `Hmac::finalize_into`. Both consume the object, so a second finalize, or an update after finalize, does not compile. `Hmac::new` returns `Error::InvalidInput` for a key under 14 bytes. It checks a received MAC with `Hmac::verify`, which consumes the object, returns `Ok(())` only when the MAC is the right one, and never hands the computed MAC to the caller. `sha1` and `Sha1::new` return `Error::AlgorithmRestricted { service: Service::Sha1 }` in every profile; HMAC-SHA-1 and the key derivation functions over it work as before. A SHAKE caller either converts the object with `into_reader`, after which only squeezing compiles, or keeps the `&mut self` calls, where an out-of-order call makes every later squeeze return `Error::InvalidInput`. No call panics, in a debug or a release build. A message past the length bound of SHA-1 or SHA-2 yields `Error::InvalidInput` and no digest.

**A C caller** has the 17 one-shot functions with one documented check order, and 30 more: one-shot SHAKE128 and SHAKE256, and streaming handles for the ten digests, the seven HMAC pairings and the two XOFs. A handle is created, updated any number of times, finalized or squeezed, and freed. Every function's header contract lists each code it returns, in the order the checks run. A failed call leaves the caller's output buffer unwritten.

**A Rust caller of the `oxicrypt` crate** reaches every C function of the family through a safe function or type with the same service, checks and refusals.

**A caller who initializes with the acceleration setting on** (`prd/module.md`) has SHA-224, SHA-256 and everything built on them run an accelerated compression wherever the processor supports one, with the same results. A caller who changes nothing gets the portable implementations, as before. The four-way permutation follows the setting as well, but in the validated configuration no service reaches it: `Sponge4` is called only by the batched matrix expansion of `oxicrypt-ml-dsa`, which stays behind that crate's `accel-keccak` feature, off in the validated configuration. With the setting on, ML-DSA there gains nothing from the four-way permutation until the ML-DSA review.

**An operator** sees one self-test for each implementation of the SHA-256 compression and of the four-way permutation at power-up. **An operator** also sees one CAST per hash function, per XOF and per HMAC pairing at power-up, each hash and SHAKE CAST over a message longer than one block, each HMAC CAST over a 14-byte key and at least 28 bytes of message, all compared at full length, and reads in the Security Policy which lengths, key sizes and uses are approved. After the module enters its error state, an object or handle created earlier and used through the service interface absorbs nothing more and writes no digest, MAC or XOF output. The indicator of a streaming service is the success of its finalize or squeeze call.

## Interfaces

### Guards

- **Entry gate of a service:** `oxicrypt_module::require_operational`, then `oxicrypt_module::require_allowed(service)`. Used by every public constructor and one-shot function.
- **State read of an absorbing call.** `update` on every hash and SHAKE type, `finalize` on `Shake128` and `Shake256`, `Hmac::update`, `Sponge::absorb` and `Sponge4::absorb_4` read the module state once, through `oxicrypt_module::state`, before they compress or permute. In `State::SelfTest` and `State::Operational` the call proceeds, on any thread, so the power-up self-tests, the integrity test and the worker threads a self-test lends its proof to all run. In `State::Error`, `State::IntegrityUnverified` and `State::PowerOff` the call zeroizes the object and marks it refused; the output call reports it. `Sponge::finalize` and `Sponge4::finalize_4` make no state read: they are outside the service interface, and the proof-token forms of `Sha3` pad through `Sponge::finalize`. An object from a public or hidden constructor that reads the state can be built only in `SelfTest` or `Operational`; `initial_state`, `block_empty` and `Hmac::empty` build one in any state, and its first `update` or `set_key` makes the check.
- **Entry check of an output method.** `finalize_into`, `finalize`, `squeeze`, `into_reader` and the readers' `squeeze` begin with `oxicrypt_module::require_self_test_started_token`, which returns `Error::NotOperational` in `Error`, `IntegrityUnverified` and `PowerOff`, and in `SelfTest` on every thread but the one running the power-up self-tests. `Hmac::finalize_into` passes the token it obtains to the hash's proof-token form.
- **Release check.** The one-shot functions and the forms this change adds (`finalize_into` on the hash types, `Hmac::finalize_into`, `into_reader`, the readers' `squeeze`, the `_into` one-shots) use `oxicrypt_module::require_operational_for_output`. The existing by-value `finalize` and `Shake128::squeeze`/`Shake256::squeeze` use `oxicrypt_module::require_self_test_started`, because the CASTs of other crates call them during `SelfTest`.
- **Proof-token forms** make no entry check and no release check: the token is the proof of the caller's entry check, and the enclosing service is responsible for the release check. They test the object's own phase and length counter. `Sponge`, `Sponge4`, the hidden constructors and the proof-token forms are outside the service interface, and the Security Policy says so. The `tools/doc-guard` test `token_form_callers_are_listed` lists every call of a `_with` form, of `Sponge::squeeze` and of `Sponge4::squeeze_4` outside the three crates together with the state check that follows it in its service, or a reviewed exception, and fails on a call it does not list.
- **Hidden constructors** (`new_internal`, `new_with`) keep `require_self_test_started` and its token form unchanged.

### Hash types (`oxicrypt-sha`)

For each hash type `H` with digest length `N` (`Sha1` 20, `Sha224` 28, `Sha256` 32, `Sha384` 48, `Sha512` 64, `Sha512_224` 28, `Sha512_256` 32, `Sha3<144, 28>`, `Sha3<136, 32>`, `Sha3<104, 48>`, `Sha3<72, 64>`):

| Function | Signature | Contract |
|---|---|---|
| `H::new` (`Sha3_224::new_224`, `Sha3_256::new_256`, `Sha3_384::new_384`, `Sha3_512::new_512`) | `pub fn new() -> Result<Self, Error>` | Entry gate. `Sha1::new` is refused in every profile, see SHA-1 below. Unchanged otherwise. |
| `H::new_internal`, `Sha256::new_with`, `Sha512::new_with` | unchanged | Unchanged. |
| `H::initial_state` (new, hidden) | `pub const fn initial_state() -> Self` | The initial state, with no module state read and no guard. `BlockHash::block_empty` is its only caller outside test code: the `tools/doc-guard` test `initial_state_has_one_caller` reads the workspace and fails on a call of `initial_state`, outside test code, that is not in one of the eleven `block_empty` implementations. The crate-private `new_unguarded` remains as the initial state for `new`, `new_internal` and `new_with`. An object from it meets the state read of `update` and the entry check of an output method like any other. |
| `H::update` | `pub fn update(&mut self, data: &[u8])`, unchanged | The state read of an absorbing call, then absorbs. For SHA-1 and SHA-2, a call that would take the message past the length bound zeroizes the chaining value and the buffer and marks the object refused; later updates do nothing. Whole blocks are compressed from `data` by reference; only a trailing partial block is copied, into the object's own buffer, and a block completed in that buffer is zeroized there as soon as it has been compressed. |
| `H::finalize_into` (new; not on `Sha1`) | `pub fn finalize_into(self, out: &mut [u8; N]) -> Result<(), Error>` | Checks in order: the entry check, else `Error::NotOperational`; the object is not refused, else `Error::InvalidInput` when it passed the length bound and `Error::NotOperational` when an update found the module outside `SelfTest` and `Operational`; pads in the object's buffer and compresses; release check, else `Error::NotOperational`; then writes the digest words straight into `out`. `out` is written only on success. |
| `H::finalize_into_with` (new, hidden) | `pub fn finalize_into_with(self, started: &SelfTestStarted, out: &mut [u8; N]) -> Result<(), Error>` | The refusal test, the padding and compression, and the write, with no state check of its own. |
| `H::finalize_in_place` (new, hidden) | `pub fn finalize_in_place(&mut self, started: &SelfTestStarted, out: &mut [u8; N]) -> Result<(), Error>` | As `finalize_into_with`, for an object that cannot be moved: it writes the digest, zeroizes the chaining value and the buffer where they lie, and leaves the object refused. The C handle uses it. |
| `H::finalize` (removed on `Sha1`) | `pub fn finalize(self) -> Result<[u8; N], Error>`, unchanged signature | By-value form with the checks of `finalize_into` in the same order, its release check being the one Guards gives the by-value forms, into a local array that is returned. |
| `H::finalize_with` (hidden) | `pub fn finalize_with(self, started: &SelfTestStarted) -> [u8; N]`, unchanged signature | By-value form of `finalize_into_with`. It cannot return an error. For a refused object it calls `oxicrypt_module::enter_error_state("hash message length bound")` and returns `[0u8; N]`; every later state check refuses. A refused object needs a message past the length bound of its function (at least 2^61 bytes), or a module already outside `SelfTest` and `Operational`; the form returns no reason, and makes the same call with the same text for either. The rustdoc of `enter_error_state` gains this cause and the sponge's. |
| `sha224`, `sha256`, `sha384`, `sha512`, `sha512_224`, `sha512_256`, `sha3_224`, `sha3_256`, `sha3_384`, `sha3_512` | `pub fn sha256(data: &[u8]) -> Result<[u8; 32], Error>`, unchanged signatures | Entry gate, hash, then the release check of a one-shot function before the array is returned. |
| `sha224_into` … `sha3_512_into` (ten, new) | `pub fn sha256_into(data: &[u8], out: &mut [u8; 32]) -> Result<(), Error>` | Entry gate, hash, release check, write. `out` is written only on success. |
| `sha1` | unchanged signature | Returns `Error::AlgorithmRestricted { service: Service::Sha1 }` in every profile. There is no `sha1_into`. |

`Sha3<RATE, OUT>` carries a compile-time assertion that `(RATE, OUT)` is one of `(144, 28)`, `(136, 32)`, `(104, 48)`, `(72, 64)`; any other instantiation does not compile. `Sponge<RATE>` and `Sponge4<RATE>` carry a compile-time assertion that `RATE` is a multiple of 8, above 0 and below 200.

The hash types keep `Clone`: a clone is a second state the caller owns, and each zeroizes its chaining value and buffer on drop. None implements `Copy` or prints its state through `Debug`.

**By-value forms and how long they remain.** `finalize`, `finalize_with`, the one-shot functions and `shake128`/`shake256` stay, because crates outside this change call them. `finalize` and `finalize_with` are removed in the release that follows the last of the deferred crates (entropy, Ed25519, ECDSA, RSA, ML-KEM, ML-DSA, SLH-DSA, LMS and XMSS) moving to the into forms; `ROADMAP.md` carries one line per crate and one for the removal. The one-shot by-value functions stay for input that is public. The documentation of every by-value output form says so and names the into form to use for a secret: `finalize`, `finalize_with`, the ten digest one-shots, `shake128` and `shake256`, and the by-value `Module` digest functions of the `oxicrypt` crate.

### Length bound

SHA-1, SHA-224 and SHA-256 count message bytes in a `u64` and accept at most 2^61 − 1 bytes. SHA-384, SHA-512, SHA-512/224 and SHA-512/256 count message bytes in a `u64` and accept at most 2^64 − 1 bytes, the capacity of the counter, which is below the standard's bound; the 128-bit length field of the padding is computed in `u128`. The counter is advanced with a checked addition before any block of the call is compressed. SHA-3 and SHAKE keep no length and have no bound. The test `length_bound_refuses_without_digest`, in each of `sha1.rs`, `sha256.rs` and `sha512.rs`, builds a hasher and presets it through the seam below so that its counter is one block below the length bound (2^61 − 65 bytes, which leaves 63 bytes in the buffer, for the 64-byte block; 2^64 − 129 bytes and 127 buffered bytes for the 128-byte block). One arm updates one block, which reaches the bound exactly, and asserts that the object is not refused and that `finalize_into_with` returns a digest. A second arm updates one byte more and asserts that `finalize_into_with` returns `Error::InvalidInput`, that `out` is unchanged and that the chaining value reads as zero. A third arm, run in a child process, makes the same updates and calls the by-value `finalize_with`, and asserts an all-zero return and a module in its error state. The tests use the proof-token forms so that `sha1.rs` has the same three arms. An HMAC over SHA-3 has no bound, because the bound of FIPS 198-1 for a 72-byte block is above any length a counter of the module can hold.

**The seam.** A message of 2^61 bytes cannot be fed, so the bound is reached through `preset_message_len(&mut self, bytes: u64)`, a hidden method on `Sha1`, `Sha224`, `Sha256`, `Sha384`, `Sha512`, `Sha512_224` and `Sha512_256` that sets the byte counter to `bytes` and the buffer fill to `bytes` modulo the block size, with zero bytes. It compiles only under `cfg(test)` or the feature `fault-injection`, which `oxicrypt-sha` gains, default off, as `oxicrypt-drbg` and `oxicrypt-platform` declare theirs. `oxicrypt-hmac` gains `fault-injection = ["oxicrypt-sha/fault-injection"]` and, under it, `Hmac::preset_message_len`, which presets the inner hash; `oxicrypt-ffi`'s `fault-injection` feature forwards to both, and its tests under that feature preset the object inside a handle, so no C symbol is exported for the seam. With it, tests reach the bound through `finalize_into`, `finalize_in_place`, `Hmac::finalize_into`, `oxi_hash_finalize` and `oxi_hmac_finalize`, and assert code 5, an unwritten output and a refused handle. A one-shot function builds its own object and takes the same `update` and finalize path; no slice reaches its bound, so its refusal is covered by those tests and by no test of its own. SHAKE and SHA-3 have no bound and no seam. Under the same feature, and under `cfg(test)` inside each crate, `oxicrypt-sha` and `oxicrypt-hmac` hold four more kinds of test-only entry point and no other: a fault at a named checkpoint of a call, a count of the calls of each compression function and of the permutation, a read of an object's state in place, and a count of zeroize calls. `oxicrypt-xof` gains no feature; its unit tests reach them through a dev-dependency on `oxicrypt-sha` with the feature on. None compiles in a default or validated build, so the code Open risks R3 and R5 measure is the default build's. The feature is absent from the default build and from the validated build: `validated_build_matches_its_definition` fails when the validated library's feature set names `fault-injection`.

### Sponge (`oxicrypt_sha::keccak`)

`Sponge<RATE>` and `Sponge4<RATE>` hold a phase.

| Function | Signature | Contract |
|---|---|---|
| `Sponge::new_internal`, `Sponge::new_with`, `Sponge4::new_internal`, `Sponge4::new_with` | unchanged | Unchanged. |
| `Sponge::absorb` | `pub fn absorb(&mut self, data: &[u8])`, unchanged | The state read of an absorbing call. Absorbing: absorbs. Any other phase: zeroizes the state and enters refused. |
| `Sponge::finalize` | `pub fn finalize(&mut self, domain: u8)`, unchanged | Absorbing: pads and enters squeezing. Any other phase: zeroizes the state and enters refused. |
| `Sponge::squeeze` | `pub fn squeeze(&mut self, out: &mut [u8]) -> Result<(), Error>` (returned nothing) | Squeezing: writes `out.len()` bytes. Any other phase: `Error::InvalidInput`, or `Error::NotOperational` when a state read refused the object; `out` unwritten, state zeroized, phase refused. An empty `out` in the squeezing phase returns `Ok`. |
| `Sponge4::absorb_4` | `pub fn absorb_4(&mut self, inputs: [&[u8]; 4])`, unchanged | The state read of an absorbing call. Absorbing with four inputs of one length: absorbs. Inputs of unequal length, or any other phase: zeroizes the four states and enters refused. |
| `Sponge4::finalize_4` | unchanged | As `Sponge::finalize`. |
| `Sponge4::squeeze_4` | `pub fn squeeze_4(&mut self, outs: [&mut [u8]; 4])`, unchanged | Squeezing with four outputs of one length: writes them. Outputs of unequal length, or any other phase, checked in every build: the four states are zeroized, every output is filled with zeros, the phase is refused and the function calls `oxicrypt_module::enter_error_state("sponge call order")`. |
| `keccak_f1600` | unchanged | Its scratch arrays are one aggregate, zeroized once when the 24 rounds end. |

Every `debug_assert!` on call order or length in `keccak.rs`, `sha3.rs` and `crates/oxicrypt-xof/src/lib.rs` is replaced by these checks. The refusal arrives at the output call. A form that returns `Result` returns `Error::InvalidInput`. A hidden form that returns nothing, and whose callers outside the three crates are not edited, zeroizes, fills its output with zeros and puts the module in its error state; a zero output ends every rejection-sampling loop that reads it, and every later state check refuses. At each of the seven calls of `squeeze_with` and the one call of `squeeze_4` outside the three crates the object is built, updated, finalized and squeezed in straight-line code, so the branch is reached from them only when a state read has already refused the object.

### SHAKE (`oxicrypt-xof`)

For `X` in `Shake128` (rate 168) and `Shake256` (rate 136):

| Function | Signature | Contract |
|---|---|---|
| `X::new` | unchanged | Entry gate with `Service::Shake128` or `Service::Shake256`. |
| `X::new_internal`, `X::new_with` | unchanged | Unchanged. |
| `X::update` | `pub fn update(&mut self, data: &[u8])`, unchanged | As `Sponge::absorb`. |
| `X::finalize` | `pub fn finalize(&mut self)`, unchanged | The state read of an absorbing call, then as `Sponge::finalize` with domain byte `0x1f`. A second call enters refused. |
| `X::squeeze` | `pub fn squeeze(&mut self, out: &mut [u8]) -> Result<(), Error>`, unchanged signature | Checks in order: the entry check, else `Error::NotOperational`; phase is squeezing, else `Error::InvalidInput` (`Error::NotOperational` for an object an update or `finalize` refused for the module state); squeezes into `out`, permuting between blocks; release check, on whose refusal `out` is zeroized and `Error::NotOperational` returned. After any error `out` holds no output. Each call makes both checks. |
| `X::squeeze_with` (hidden) | `pub fn squeeze_with(&mut self, started: &SelfTestStarted, out: &mut [u8])`, unchanged | Squeezing: writes. Any other phase, checked in every build: the state is zeroized, `out` is filled with zeros, the phase is refused and the function calls `oxicrypt_module::enter_error_state("sponge call order")`. |
| `X::into_reader` (new) | `pub fn into_reader(self) -> Result<XReader, Error>` | The entry check; then, absorbing: pads, makes the release check and returns the reader; on a refusal of the release check the object is zeroized and `Error::NotOperational` returned. Any other phase: `Error::InvalidInput`, or `Error::NotOperational` when an update or `finalize` refused the object for the module state. |
| `Shake128Reader::squeeze`, `Shake256Reader::squeeze` (new) | `pub fn squeeze(&mut self, out: &mut [u8]) -> Result<(), Error>` | The entry check, the squeeze into `out`, then the release check, on whose refusal `out` is zeroized. The reader has no absorb or finalize call, so no call order can be wrong. It implements neither `Clone` nor `Copy`. |
| `shake128`, `shake256` | `pub fn shake128<const OUT_LEN: usize>(data: &[u8]) -> Result<[u8; OUT_LEN], Error>`, unchanged | By-value form over `shake128_into`. |
| `shake128_into`, `shake256_into` (new) | `pub fn shake128_into(data: &[u8], out: &mut [u8]) -> Result<(), Error>` | Entry gate, absorb, pad, squeeze into `out`, release check, on whose refusal `out` is zeroized. |

Output is in whole bytes. Any output length is accepted, zero included: a zero-length squeeze makes the entry check, the phase check and the release check and writes nothing. Successive squeezes return successive bytes of the one output string of FIPS 202, whatever the split, which the test `squeeze_split_matches_one_shot` asserts for every split point of a 400-byte output. `Service::Shake128` and `Service::Shake256` stay admitted by the unrestricted profile only and stay out of the CNSA 1.0, CNSA 2.0 and migration lists.

The SP 800-185 types in the same file reach the sponge through the same phase-checked calls, and no signature of theirs changes. Their private cores return the sponge's `Result`. Their six public `finalize_into` forms and eight public `squeeze` forms, which already return `Result`, propagate `Error::InvalidInput`, so a second `finalize_into` returns an error and not an unwritten tag. Their fourteen hidden forms (six `finalize_into_with`, at `lib.rs:754`, `:821`, `:1105`, `:1159`, `:1475`, `:1531`; eight `squeeze_with`, at `:501`, `:573`, `:901`, `:974`, `:1220`, `:1276`, `:1593`, `:1648`), which return nothing and have no caller outside the file, treat an error from the core as `X::squeeze_with` does: zeroize, zero-fill the output, enter the error state.

### HMAC (`oxicrypt-hmac`)

```rust
pub struct Hmac<H: BlockHash<B, L>, const B: usize, const L: usize> { inner: H, outer: H, phase: Phase }

impl<H: BlockHash<B, L>, const B: usize, const L: usize> Hmac<H, B, L> {
    pub fn new(key: &[u8]) -> Result<Self, Error>;
    #[doc(hidden)] pub fn new_internal(key: &[u8]) -> Result<Self, Error>;
    #[doc(hidden)] pub fn empty() -> Self;
    #[doc(hidden)] pub fn set_key(&mut self, key: &[u8]) -> Result<(), Error>;
    pub fn update(&mut self, data: &[u8]);
    pub fn finalize_into(self, out: &mut [u8; L]) -> Result<(), Error>;
    #[doc(hidden)] pub fn finalize_into_with(self, started: &SelfTestStarted, out: &mut [u8; L]) -> Result<(), Error>;
    #[doc(hidden)] pub fn finalize_in_place(&mut self, started: &SelfTestStarted, out: &mut [u8; L]) -> Result<(), Error>;
    pub fn verify(self, mac: &[u8; L]) -> Result<(), MacError>;
    #[doc(hidden)] pub fn verify_in_place(&mut self, mac: &[u8; L]) -> Result<(), MacError>;
}

#[non_exhaustive]
pub enum MacError { Mismatch, Module(Error) }
```

- `new` checks in order: `require_operational` (`Error::NotOperational`), `require_allowed(H::HMAC_SERVICE)` (`Error::AlgorithmRestricted`), `key.len() < 14` or `key.len() > 65_536` (`Error::InvalidInput`). It then builds the keyed state. A key of 14 to 65,536 bytes is accepted, which is the range registered for algorithm testing; a key longer than `B` is hashed first. The caller learns the reason for `Error::InvalidInput` from the rustdoc of `new`, which names the 14-byte minimum with its clause and the 65,536-byte maximum, and from the Security Policy's HMAC key rule.
- `Hmac` holds two hash states and a private `phase` field with three values: unkeyed, keyed and refused, the last with its reason. It has no third hash field: wherever an initial state is needed, `block_empty` supplies it, so nothing is cloned. A key longer than `B` is hashed in a hash object from `block_empty` inside the one keying function that `new_internal` and `set_key` share, and that object and the digest are zeroized there.
- `empty` returns an object that holds two unkeyed hash states, which are public constants, and whose phase is unkeyed. It reads no module state. `set_key` makes the checks of `new`, in the same order, on an unkeyed object and absorbs the padded key into the two states where they lie, so no keyed state is moved; on a keyed object it returns `Error::InvalidInput`. When the absorption of the key finds the module outside `SelfTest` and `Operational`, `new`, `new_internal` and `set_key` return `Error::NotOperational`. `new` and `new_internal` then return no object, and `set_key` zeroizes what the two states held and leaves the object unkeyed. `finalize_in_place` writes the MAC, zeroizes both states where they lie and leaves the object refused. `update` on an unkeyed object marks it refused, and every finalize of an unkeyed or refused object returns `Error::InvalidInput`, or `Error::NotOperational` when an update refused it for the module state, and writes nothing. This is the shape of the AES key types: an owned empty object, an in-place setter, and `Drop` covering every path. The C handle uses the three hidden functions.
- `new_internal` makes no key-length check. Each service built on it keeps its own rule: the SP 800-108 functions their 14-byte key-derivation key, PBKDF2 its password rule, HKDF its salt and input keying material rules, HMAC_DRBG its internal key, the TLS functions theirs.
- `finalize_into` checks in order: `require_self_test_started_token`, else `Error::NotOperational`; the object is keyed and the inner hash is not refused, else `Error::InvalidInput`, or `Error::NotOperational` when an update refused the object for the module state; computes the inner digest into a zeroized local, absorbs it into the outer state and has the outer hash write the MAC into `out` through its proof-token form, with the token from the first step; release check, on whose refusal `out` is zeroized and `Error::NotOperational` returned. After any error `out` holds no output. The MAC is `L` bytes; no function returns a shorter one.
- `verify` checks a received MAC. It makes the checks of `finalize_into` in the same order, computes the MAC into a zeroizing local of `L` bytes, compares that local with `mac` by `oxicrypt_module::ct_eq`, and makes the release check before it returns either answer: `Ok(())` when the two are equal, `Err(MacError::Mismatch)` when they differ, and `Err(MacError::Module(Error::NotOperational))` in place of both when the release check refuses. Every other error of `finalize_into` is returned inside `MacError::Module`. The received MAC is an array of `L` bytes, so a MAC of another length does not compile; no function verifies a truncated MAC. The computed MAC is zeroized on every path and no function returns it. `verify` consumes the object, as `finalize_into` does.
- `verify_in_place` is the form the C handle uses. It does what `verify` does on an object that stays where it lies: it takes the state token itself, computes through `finalize_in_place` into a zeroizing local, compares, makes the release check, and leaves the object zeroized and refused whatever the answer.
- `MacError` is the error type of the two verify functions. A mismatch is not a variant of `oxicrypt_module::Error`, which carries refusals; `MacError` keeps the two apart as `ModeError` does for the AES modes, and it is `#[non_exhaustive]`.
- No comparison of a computed MAC with a received one is written outside these two functions. A service of another crate that checks an HMAC value, in a key-confirmation step for example, calls `verify` or compares with `oxicrypt_module::ct_eq`.
- `finalize` and `finalize_with` are removed. A second finalize, and an update after finalize, do not compile.
- `K0`, the two padded keys and the digest of a long key are zeroizing locals, wiped on every path out of the constructor, an early error return included.
- **The keyed state as a CSP.** `Hmac` implements none of `Clone`, `Copy` and `Debug`. The `blank` field is removed, and `BlockHash` loses its `Clone` bound, so no code path duplicates a keyed state. Dropping an `Hmac` drops both hash states, each of which zeroizes itself. `new` returns the object by value and Rust may move it; source code cannot wipe the place a moved value left. The C handle therefore holds an `empty` object, keys it with `set_key` and finalizes it with `finalize_in_place`, so its keyed state is built, used and zeroized in one place.
- `BlockHash` becomes `pub trait BlockHash<const B: usize, const L: usize>: Sized + sealed::Sealed` with `HMAC_SERVICE`, `block_new`, `block_update`, `fn block_empty() -> Self` (the initial state, with no module state read; it calls `initial_state`), `fn block_finalize_in_place(&mut self, started: &SelfTestStarted, out: &mut [u8; L]) -> Result<(), Error>`, and `fn block_finalize_into(self, started: &SelfTestStarted, out: &mut [u8; L]) -> Result<(), Error>` in place of `block_finalize`. It is sealed: only the eleven hash instantiations of this crate implement it.
- Profiles are unchanged: `Service::HmacSha384` and `Service::HmacSha512` under CNSA 2.0, `Service::HmacSha384` under CNSA 1.0, their union under migration, all eleven unrestricted.

### SHA-1

- `sha1` and `Sha1::new` return `Error::AlgorithmRestricted { service: Service::Sha1 }` in every profile. `oxicrypt_module::is_allowed` returns `false` for `Service::Sha1` under `AlgorithmProfile::Unrestricted` as it already does under the other three. `Service::Sha1` stays in the enum so that the refusal names it.
- `Sha1` keeps only `new_internal`, the hidden `initial_state`, `update` and the proof-token forms `finalize_into_with`, `finalize_in_place` and `finalize_with`. Its non-token `finalize` is removed and it gains no `finalize_into`, so no public call turns a `Sha1` into a digest. `oxicrypt-hmac` already finalizes through the proof-token form. The edits this needs outside `oxicrypt-sha`: the `oxi` tool, whose `hash` subcommand keeps the name `sha1` and its call of `sha1` (`oxi/src/main.rs:533`), so that `oxi hash sha1` reports the module's `AlgorithmRestricted` refusal on standard error and exits with code 1 as it does for any algorithm the profile refuses, prints no digest, and its usage text (`:163`) lists `sha1` as accepted by `hmac` only; the rustdoc of `Error::AlgorithmRestricted` (which says a less restrictive profile admits the service), `is_allowed`, and the module test that asserts the unrestricted profile admits `Service::Sha1`. What remains is for `oxicrypt_hmac::HmacSha1` and through it `Service::KbkdfHmacSha1` and `Service::Pbkdf2HmacSha1`. Production code outside `oxicrypt-sha` that reaches SHA-1 is in `oxicrypt-hmac` and `oxicrypt-kdf` only, and neither changes its service set.
- `Service::HmacSha1` stays an approved service at full length under the unrestricted profile.
- No C function reaches standalone SHA-1 or HMAC-SHA-1, and none is added.
- `oxicrypt_sha::sha1::self_test` stays in the power-up inventory, because the module still implements SHA-1 (IG 10.3.A Resolution 2). The power-up runner executes every entry of the inventory whatever the profile (`crates/oxicrypt-module/src/lib.rs:817-822`; the profile is stored afterwards, `:836`), and `sha1::self_test` is the first entry of `oxicrypt_sha::KATS` and builds its hasher without the profile gate, so refusing `Service::Sha1` drops no CAST. The regression test `sha1_cast_runs_under_every_profile` initializes the module under each of the four profiles and asserts that `sha1::self_test` ran.
- The ACVP harness drives SHA-1 through `Sha1::new_internal`.

### Zeroization inside the hash code

| Value | Where | What changes |
|---|---|---|
| Copy of a whole input block | `update` of SHA-1, SHA-224, SHA-256 and the SHA-512 family | Removed: the compression function takes `&[u8; 64]` or `&[u8; 128]` borrowed from the caller's slice. |
| Padding block (`fixed`, `block`) | `finalize*` of the same types | Removed: padding is written in the object's own buffer, which `Drop` zeroizes. |
| A block completed in the object's buffer | `update` and `finalize*` of the same types; the rate buffer of the sponge where it keeps one | Zeroized in the buffer immediately after it is compressed, so the buffer holds only bytes not yet compressed. |
| Message schedule `w` | each compression function | A field of one local aggregate, zeroized at the end of every compression. |
| Working variables `a` to `h` (`a` to `e` for SHA-1) and `T1`, `T2` | each compression function | Fields of the same aggregate, as arrays, so that one zeroize call covers every named intermediate. The function has no other local of a type that can hold message-derived data. |
| `c`, `d`, `b` scratch | `keccak_f1600` (`keccak.rs:87`, `:91`, `:102`) | One aggregate, zeroized when the permutation returns. |
| Serialization buffer `out` | `finalize*` of every hash type, `Sponge::squeeze` | Removed in the into forms: words are written into the caller's array. In the by-value forms the local array is the return value. |
| `w3_be` | `sha512_t.rs:121` | Removed: SHA-512/224 writes its last four bytes from the word directly. |
| `K0`, padded keys, long-key digest, inner digest | `oxicrypt-hmac` | Zeroizing locals. |
| Staged digest and MAC | the C functions | Zeroizing locals of `oxicrypt-ffi`. |

**What source code guarantees.** Every named local that holds message-derived or key-derived data, except the array a by-value form returns, as the table above says, and the output a self-test computes, is either absent or overwritten through the functions of `oxicrypt_zeroize`, whose writes the compiler does not remove, before the function returns on every path. **What it cannot guarantee.** The compiler may keep a value in a register, spill it to a stack slot it chooses, or copy it when it moves or inlines; Rust gives no way to name or wipe those places. Unnamed temporaries, such as the four or eight bytes of one `to_be_bytes` call, are in that class. The Security Policy states both sentences.

**Acceptance.** `tools/doc-guard` gains the test `hash_cores_have_no_plain_intermediate_buffers`, built on the scan that `slh_dsa_has_no_plain_intermediate_buffers` uses. It reads `sha1.rs`, `sha224.rs`, `sha256.rs`, `sha384.rs`, `sha512.rs`, `sha512_t.rs`, `sha3.rs`, `keccak.rs`, `crates/oxicrypt-hmac/src/lib.rs` and the SHAKE region of `crates/oxicrypt-xof/src/lib.rs`, and fails on any array local that is neither a zeroizing binding nor in a reviewed list of public constants. It names witness functions (each compression function, each `update` that zeroizes a compressed block in its buffer, `keccak_f1600`, and `Hmac::new_internal` and `Hmac::set_key`, or the one keying function both call) in which the scan must find a zeroizing binding, and a minimum count, so that a scan that stops reading fails. In the witness functions it also fails on an integer `let` binding outside the zeroized aggregate, loop indices apart, so a scalar working variable does not pass. `crates/oxicrypt-hmac/tests/key_derived_locals_wiped.rs` accepts only an unconditional wipe. The benchmark suite gains cases for SHA-1, SHA-224, SHA-384, SHA-512/224, SHA-512/256, streaming SHA-512, sub-block SHA-256, the lengths either side of a padding boundary (55, 56, 64, 111, 112 and 128 bytes), HMAC-SHA-512 and Hash_DRBG. Each case is run before and after the change on one machine in one session, and both figures are recorded in the run record. The same record holds, before and after, the post-quantum benchmarks whose loops call `update` and the sample statistics of the jitter source, since the state read of an absorbing call adds one atomic load to each (Open risk R5). No figure is a pass or fail threshold.

### Crates updated to write output into caller-owned storage

| Crate | Sites | Change |
|---|---|---|
| `oxicrypt-sha`, `oxicrypt-hmac`, `oxicrypt-xof` | all | As above. |
| `oxicrypt-kdf` | the PRF trait (`prf_finalize`, declared at `lib.rs:178`, implemented by `impl_prf_hmac!` at `lib.rs:436-438`) and its callers in HKDF, PBKDF2 and the SP 800-108 functions | The trait method `prf_finalize` becomes an into form over `Hmac::finalize_into_with`; each block of output is computed in zeroized storage. Public signatures of the key derivation services do not change. |
| `oxicrypt-tls-kdf` | `lib.rs:365-395` | The same, through the PRF trait, and so through `Hmac::finalize_into_with`, which its CASTs can call during the self-tests. |
| `oxicrypt-drbg` | `hmac.rs:158-193` (`HmacAlg::mac` implementations), `hash.rs:176-206`; `seed.rs:84-95`, which calls no hash and gains a zeroizing binding only | `HmacAlg::mac` writes through `Hmac::finalize_into_with` and the Hash_DRBG digest calls through `finalize_into_with`, each with a token taken by `require_self_test_started_token` at the site's entry, into the DRBG's own zeroized working storage. The sites run during the power-up self-tests, where the public into forms refuse at their release check. |
| `oxicrypt-integrity` | `key_fingerprint` at `lib.rs:484-486`, the crate's one digest site; `verify.rs:325` is its caller and does not change | The fingerprint is computed by `finalize_into_with`, with a token taken the same way, into a zeroized local; the integrity test runs before the module is operational. This crate is not one of the families that move; it moves as a stated exception, because ISO/IEC 19790 [05.10] is a "shall" for the temporaries of the integrity test. |
| `oxicrypt-ffi` | the 17 functions | Staged through the public into forms. No self-test calls them, so their release check is met only on an operational module. |
| `oxicrypt-module` | `is_allowed`, the rustdoc of `Error::AlgorithmRestricted` and of `enter_error_state`, the profile test | As SHA-1 above. |
| The `oxi` tool, the ACVP harness, `benches`, `tools`, `playground`, the examples and `docs` | every call of the removed `Hmac::finalize`, of `Sha1::new` or `sha1`, and every HMAC key under 14 bytes, among them `benches/benches/hmac.rs:21`, `docs/usage.md:83` (a 13-byte key) and `lama.yaml:110` | Moved to `finalize_into`, to a key of at least 14 bytes, or to `Sha1::new_internal` in the harness. The `oxi` tool keeps its call of `sha1` and reports the refusal, as the SHA-1 section states. |

No file of `oxicrypt-ml-kem`, `oxicrypt-slh-dsa`, `oxicrypt-lms`, `oxicrypt-xmss`, `oxicrypt-eddsa`, `oxicrypt-ecdsa`, `oxicrypt-rsa` or `oxicrypt-entropy` is edited. In `oxicrypt-ml-dsa` the only edit is one line of its manifest, with the comment above it, stated in "Acceleration: build"; no source file of that crate changes.

Deferred, each with a line in `ROADMAP.md`: the conditioned-seed digest of `oxicrypt-entropy` (`pipeline.rs:234`), which is a family of its own, the by-value digest sites of `oxicrypt-eddsa` (`ed25519.rs:81`, `:100`, `:111`), `oxicrypt-ecdsa` (`p384_ecdsa.rs:238`), `oxicrypt-rsa` (`pss.rs:71`), and the post-quantum crates `oxicrypt-ml-kem`, `oxicrypt-ml-dsa`, `oxicrypt-slh-dsa`, `oxicrypt-lms` and `oxicrypt-xmss`. Each moves in the review of its own family.

### Self-tests

The power-up inventory holds one CAST per function of this family: eleven hash CASTs (`sha1::self_test`, `sha224::self_test`, `sha256::self_test`, `sha384::self_test`, `sha512::self_test`, `sha512_t::self_test_224`, `sha512_t::self_test_256`, `sha3::self_test_224`, `self_test_256`, `self_test_384`, `self_test_512`), two SHAKE CASTs (`self_test_128`, `self_test_256` of `oxicrypt-xof`) and eleven HMAC CASTs (`self_test_sha1`, `self_test_sha224`, `self_test_sha256`, `self_test_sha384`, `self_test_sha512`, `self_test_sha512_224`, `self_test_sha512_256`, `self_test_sha3_224`, `self_test_sha3_256`, `self_test_sha3_384`, `self_test_sha3_512`). Beside these 24, `oxicrypt_sha::KATS` holds one entry per implementation of the SHA-256 compression and of the four-way permutation, which "Acceleration: self-tests" specifies.

- **Hash CASTs.** Each message is longer than one block of its compression function, so the buffered path crosses a block boundary and the compression runs more than once: at least 65 bytes for SHA-1, SHA-224 and SHA-256, at least 129 bytes for the SHA-512 family, and more than the rate (144, 136, 104, 72 bytes) for SHA3-224, SHA3-256, SHA3-384 and SHA3-512. Each CAST feeds its message in two updates, split inside a block, because whole blocks passed in one update bypass the buffer. The whole digest is compared.
- **SHAKE CASTs.** Each message is longer than the rate (168 and 136 bytes) and each output is longer than the rate, so the test crosses a permutation while absorbing and again while squeezing. The whole output is compared.
- **HMAC CASTs.** Each uses a 14-byte key and a message of at least 28 bytes and compares all `L` bytes of the MAC. The branch for a key longer than `B` is not run at power-up; unit tests and the ACVP vectors run it.
- **HMAC vectors.** No NIST-issued HMAC vector has a 14-byte key and a full-length MAC, so the eleven expected MACs come from an independent generator, as the PBKDF2 slice recorded in `vendor/nist/MANIFEST.toml` does. The generator shares no code with the module. It writes nothing until it has reproduced a NIST-issued HMAC case for the same variant, and the vector manifest names that anchor case per variant. It has a `--check` mode that regenerates the vectors and compares them with the recorded file. Each vector has a 14-byte key, a message of at least 28 bytes and the full MAC. The expected values are compiled into the CASTs as constants.
- **Hash and SHAKE vectors** come from published NIST vector sets where one of the required shape exists. For a function with none, the same rule applies: the independent generator, anchored on a NIST-issued case for that function, with the anchor in the manifest.
- **Order.** The inventory has two lists. The integrity group runs first and holds the CASTs of the algorithms the integrity test uses, an ML-DSA-87 CAST among them (AS10.20); it is the one exception to the rule that follows. In the algorithm list, the hash CASTs come first in the order above, then the SHAKE CASTs (the SP 800-185 CASTs of `oxicrypt-xof` follow them in that crate's list; they use no HMAC), then the HMAC CASTs in the order above, then every CAST of an algorithm built on them. The `tools/doc-guard` test `hash_casts_precede_their_users` reads both lists and fails when, in the algorithm list, a hash CAST follows a CAST whose algorithm uses that hash, or when the integrity group holds an entry outside its named set. If the vector of the integrity group's SHA-256 CAST changes, `SHA256_CAST_NAME` in `oxicrypt-integrity` changes with it.
- The test `kat_abc_matches_fips_180_4_appendix_b1` in `sha256.rs` is renamed `kat_abc_matches_nist_example`; FIPS 180-4 has no Appendix B.1.
- **Forms the CASTs call.** A CAST runs in `SelfTest`, where the release check of the public into forms refuses. The hash CASTs build with `new_internal` and finalize through `finalize_into_with`; the HMAC CASTs build with `Hmac::new_internal` and finalize through `Hmac::finalize_into_with`; the SHAKE CASTs build with `new_internal`, call `update` and `finalize`, and squeeze through the public `squeeze`, whose release check is `require_self_test_started`. Each of the eleven hash CASTs and the eleven HMAC CASTs takes its token by `require_self_test_started_token` at its entry; the two SHAKE CASTs take none, because `squeeze` makes its own entry check. A refusal of the token, of a constructor or of an output call is returned as `SelfTestFailure`, so a CAST called before initialization fails; the power-up runner calls each in `SelfTest` on its own thread, where all of them admit the call. A unit test that calls a hash CAST directly, or that calls `new_unguarded` and then `update`, initializes the module first: eleven call sites in `oxicrypt-sha`, each in a test module that has an `ensure_initialized` helper. The tests of `oxicrypt-hmac` and `oxicrypt-xof` that call a CAST already initialize, and no crate outside the three in Review scope changes for this. No CAST uses a crate-private constructor or output form that skips the checks, so each CAST runs the code its services run. The `tools/doc-guard` test `family_casts_call_the_token_forms` reads the bodies of the 24 CASTs, or of the function or macro several share, and fails unless each hash CAST calls `finalize_into_with`, each HMAC CAST `Hmac::finalize_into_with` and each SHAKE CAST the public `squeeze`, and fails on any other constructor than `new_internal` or any other output form in them.
- Values a CAST uses are public vectors and are not zeroized (ISO/IEC 19790 §7.9.7: "Parameters used solely for self-test purposes in 7.10 need not meet zeroisation requirements.").

### C functions: check order

All 47 functions live in `crates/oxicrypt-ffi/src/hash.rs`; the 17 existing symbols move there from `lib.rs` with their names, parameter types and return types unchanged. Every function except the three `_free` functions returns `int` and checks in this order, returning the first failure:

1. **Pointers,** by the rule of `prd/drbg.md` and `prd/aes.md`, adopted here by reference for all 47 functions. A required pointer that is NULL returns `NullPointer = 10`, whatever the length: a handle, the key bytes of an HMAC function, every output (a digest, a MAC, a SHAKE output, even of length 0) and the `out` that receives a handle. Any `10` is reported before any `5`. Then `InvalidInput = 5` for an optional pointer, which is every data pointer, that is NULL with a non-zero length; a length above `isize::MAX`; a range that ends past the top of the address space, the pointer-sized slot of a constructor's `out` included; a handle whose header is not one of the kinds of the function's handle type; and an output range or a handle that shares a byte with any other range of the call. The overlap check takes an output at its stated capacity (`out_cap`, `mac_cap`, `out_len`). In-place operation is therefore refused.
2. **Module state.** `NotOperational = 1`.
3. **Profile.** `AlgorithmRestricted = 6`, from the one-shot functions and the constructors. A handle exists only for an algorithm the profile admits, and the profile does not change within a process, so no other handle function returns this code.
4. **Process.** A handle that a call of another process held at `fork` returns `InvalidInput = 5`.
5. **Hold.** A handle another call of this process holds returns `Busy = 32` and is unchanged.
6. **Arguments.** `InvalidInput = 5` for an HMAC key under 14 bytes or over 65,536 bytes, for a call after the handle was finalized, for an update after a SHAKE handle was squeezed, and for a finalize of a SHA-2 or HMAC-SHA-2 message that passed its length bound. `BufferTooSmall = 11` for an output capacity below the digest or MAC length. `OutputTooLong = 12` for a SHAKE output request above 65,536 bytes. A one-shot digest or HMAC function returns `InvalidInput = 5` here for a SHA-224, SHA-256 or HMAC-SHA-256 message past the length bound.
7. **The operation.** `Internal = 255` when no memory can be had for a staged SHAKE output. Then the result is computed into a zeroizing staging buffer of `oxicrypt-ffi`, the module state is read again, and the buffer is copied to the caller through `write_out`. A module that is no longer operational returns `NotOperational = 1` and writes nothing.

No operation allocates before step 7. A constructor allocates its handle after steps 1 and 2 and builds the object in that allocation, as the AES constructors do, so it returns `Internal = 255` before the profile code and the key-length code. A module that is not operational leaves a handle unchanged and returns `1`. On every failure the caller's output buffer is unwritten and `*out` of a constructor is unwritten. The functions use `aes::span`, `aes::disjoint`, `aes::input`, `pq::admit` and `rbg::write_out`; none calls `slice_from_raw`. No code is added: each condition returns the existing code whose documented meaning is that condition, and `InvalidInput` otherwise.

### C functions: the 17 one-shot functions

```c
int oxi_sha224(const uint8_t *data_ptr, uintptr_t data_len, uint8_t *out);       /* 28 bytes */
int oxi_sha256(const uint8_t *data_ptr, uintptr_t data_len, uint8_t *out);       /* 32 */
int oxi_sha384(const uint8_t *data_ptr, uintptr_t data_len, uint8_t *out);       /* 48 */
int oxi_sha512(const uint8_t *data_ptr, uintptr_t data_len, uint8_t *out);       /* 64 */
int oxi_sha512_224(const uint8_t *data_ptr, uintptr_t data_len, uint8_t *out);   /* 28 */
int oxi_sha512_256(const uint8_t *data_ptr, uintptr_t data_len, uint8_t *out);   /* 32 */
int oxi_sha3_224(const uint8_t *data_ptr, uintptr_t data_len, uint8_t *out);     /* 28 */
int oxi_sha3_256(const uint8_t *data_ptr, uintptr_t data_len, uint8_t *out);     /* 32 */
int oxi_sha3_384(const uint8_t *data_ptr, uintptr_t data_len, uint8_t *out);     /* 48 */
int oxi_sha3_512(const uint8_t *data_ptr, uintptr_t data_len, uint8_t *out);     /* 64 */
int oxi_hmac_sha256(const uint8_t *key_ptr, uintptr_t key_len, const uint8_t *data_ptr, uintptr_t data_len, uint8_t *out);   /* 32 */
int oxi_hmac_sha384(/* same parameters */);     /* 48 */
int oxi_hmac_sha512(/* same parameters */);     /* 64 */
int oxi_hmac_sha3_224(/* same parameters */);   /* 28 */
int oxi_hmac_sha3_256(/* same parameters */);   /* 32 */
int oxi_hmac_sha3_384(/* same parameters */);   /* 48 */
int oxi_hmac_sha3_512(/* same parameters */);   /* 64 */
```

Codes of a digest function, in order: 10 (`out` NULL), 5 (`data_ptr` NULL with `data_len` above 0; a length or range out of range; `out` shares a byte with the data), 1, 6, 1 (SHA-224 or SHA-256: the module leaves the operational state before the message is absorbed), 5 (SHA-224 or SHA-256 message past the length bound), 1 (release check), 0.

Codes of an HMAC function, in order: 10 (`key_ptr` or `out` NULL), 5 (`data_ptr` NULL with `data_len` above 0; a length or range out of range; `out` shares a byte with the key or the data), 1, 6, 1 (the module leaves the operational state before the key is set or, for HMAC-SHA-256, the message is absorbed), 5 (`key_len` under 14 or over 65,536; an HMAC-SHA-256 message past the length bound), 1 (release check), 0.

These lists differ from the codes the 17 functions return today in four ways, each stated under This revision: a NULL data pointer with a non-zero length returns 5 where it returned 10, and a NULL key pointer returns 10 whatever `key_len`; a range that passes the end of the address space is refused; an output that overlaps an input is refused; and the key minimum applies.

### C functions: one-shot SHAKE

```c
int oxi_shake128(const uint8_t *data_ptr, uintptr_t data_len, uint8_t *out, uintptr_t out_len);
int oxi_shake256(const uint8_t *data_ptr, uintptr_t data_len, uint8_t *out, uintptr_t out_len);
```

Services `Service::Shake128` and `Service::Shake256`. `out_len` is 0 to 65,536 bytes; `out` is required even when `out_len` is 0. Codes, in order: 10 (`out` NULL), 5 (`data_ptr` NULL with `data_len` above 0; a length or range out of range; overlap), 1, 6, 12 (`out_len` above 65,536), 255, 1 (release check), 0.

### C functions: handles

Three opaque handle types: `OxiHash`, `OxiHmac` and `OxiShake`. Each is general over its algorithms, as `OxiDrbg` is over the nine DRBGs: a constructor per algorithm fixes the algorithm for the handle's life, and shared functions operate on it. Each allocation begins with an 8-byte header as the AES key handles do: a `u32` kind, which is the algorithm's `Service` identifier, and a `u32` magic that names the handle type (`0x4F58_4853` for `OxiHash`, `0x4F58_484D` for `OxiHmac`, `0x4F58_5846` for `OxiShake`). Every function reads the header through a pointer to the header type before it forms a reference of the handle's type. The header is followed by a hold word, a state word (live, squeezing for an `OxiShake`, or finalized) and the Rust object: a hash type, finalized where it lies by `finalize_in_place`; an `Hmac` made by `Hmac::empty`, keyed where it lies by `Hmac::set_key` and finalized by `Hmac::finalize_in_place`; or a `Shake128` or `Shake256`. A handle that becomes finalized has its object zeroized at that moment, whatever its type.

```c
int oxi_sha224_new(OxiHash **out);      int oxi_sha256_new(OxiHash **out);
int oxi_sha384_new(OxiHash **out);      int oxi_sha512_new(OxiHash **out);
int oxi_sha512_224_new(OxiHash **out);  int oxi_sha512_256_new(OxiHash **out);
int oxi_sha3_224_new(OxiHash **out);    int oxi_sha3_256_new(OxiHash **out);
int oxi_sha3_384_new(OxiHash **out);    int oxi_sha3_512_new(OxiHash **out);
int oxi_hash_update(OxiHash *h, const uint8_t *data_ptr, uintptr_t data_len);
int oxi_hash_finalize(OxiHash *h, uint8_t *out, uintptr_t out_cap);
void oxi_hash_free(OxiHash *h);

int oxi_hmac_sha256_new(const uint8_t *key_ptr, uintptr_t key_len, OxiHmac **out);
int oxi_hmac_sha384_new(/* same */);    int oxi_hmac_sha512_new(/* same */);
int oxi_hmac_sha3_224_new(/* same */);  int oxi_hmac_sha3_256_new(/* same */);
int oxi_hmac_sha3_384_new(/* same */);  int oxi_hmac_sha3_512_new(/* same */);
int oxi_hmac_update(OxiHmac *h, const uint8_t *data_ptr, uintptr_t data_len);
int oxi_hmac_finalize(OxiHmac *h, uint8_t *mac_out, uintptr_t mac_cap);
void oxi_hmac_free(OxiHmac *h);

int oxi_shake128_new(OxiShake **out);   int oxi_shake256_new(OxiShake **out);
int oxi_shake_update(OxiShake *h, const uint8_t *data_ptr, uintptr_t data_len);
int oxi_shake_squeeze(OxiShake *h, uint8_t *out, uintptr_t out_len);
void oxi_shake_free(OxiShake *h);
```

| Function | Codes, in order | Contract |
|---|---|---|
| The ten `OxiHash` constructors, `oxi_shake128_new`, `oxi_shake256_new` | 10 (`out` NULL), 5 (the `out` slot's range passes the end of the address space), 1, 255, 6, 1, 0 | Checks the pointer and the module state, allocates, builds the object in the allocation, checks the profile, reads the module state again, and writes `*out`. On a 6 or the second 1 the allocation is zeroized and released and `*out` is unwritten. |
| The seven `OxiHmac` constructors | 10 (`key_ptr` or `out` NULL), 5 (`key_len` or the `out` slot out of range; `out` shares a byte with the key), 1, 255, 1 (the state check of `set_key`), 6, 5 (`key_len` under 14; a key whose hash is refused for length), 1, 0 | The handle holds an `Hmac::empty` object; `Hmac::set_key` makes the profile and key checks and absorbs the key into the two hash states inside the allocation. No keyed state exists outside it. On any code after 255 the allocation is zeroized and released. The caller keeps and zeroizes its own copy of the key. |
| `oxi_hash_update`, `oxi_hmac_update`, `oxi_shake_update` | 10 (`h`), 5 (`data_ptr` NULL with `data_len` above 0; `data_len` out of range; header; data shares a byte with the handle), 1, 5 (process), 32, 5 (finalized or squeezing), 0 | Absorbs. Every refusal leaves the handle as it was. An update that takes a SHA-2 message past its length bound returns 0 and zeroizes the object, as the Rust `update` does; the finalize returns the refusal. A success acknowledges the call and is not the service's indicator. |
| `oxi_hash_finalize`, `oxi_hmac_finalize` | 10 (`h` or the output NULL), 5 (capacity out of range; header; overlap), 1, 5 (process), 32, 5 (already finalized), 11 (capacity below the digest or MAC length), 5 (message past the length bound), 1 (release check), 0 | Writes exactly the digest or MAC length, never less; bytes of the buffer past it are unwritten. Codes up to and including 11 leave the handle as it was. From the length-bound test on, the handle is finalized whatever the result: its object is zeroized, and only the `_free` function accepts it. |
| `oxi_shake_squeeze` | 10 (`h` or `out` NULL, whatever `out_len`), 5 (`out_len` out of range; header; overlap), 1, 5 (process), 32, 5 (finalized; not reachable while the error state is terminal, listed so that the order is defined), 12 (`out_len` above 65,536), 255, 1 (release check), 0 | Step 7 runs in this order: the staging allocation; then, on the first squeeze, a zero-length one included, the padding that ends the absorb phase; then the squeeze into the staging buffer; then the release check and the copy. A 255 therefore leaves the handle still absorbing. Each call returns the next `out_len` bytes of the output string and makes its own release check. An `out_len` of 0 makes every check and writes nothing. Codes up to and including 255 leave the handle as it was. On the release-check refusal nothing is written, the handle is finalized and its object zeroized: only `oxi_shake_free` accepts it. |
| `oxi_hash_free`, `oxi_hmac_free`, `oxi_shake_free` | none | Accepts NULL. Works in every module state. A handle whose header is not the function's type is not freed and stays live. Otherwise drops the Rust object, which zeroizes its state, zeroizes every byte of the allocation and releases it, through `rbg::wipe_and_free`. |

- **Ownership.** The caller owns a handle from a successful constructor until it passes it to the `_free` function of its type, once. Freeing a handle twice, or while another call uses it, is undefined behaviour, as for every handle of the library.
- **Threads.** A handle's functions may be called from several threads. One call at a time holds the handle, through one compare-and-exchange on its hold word; a call that finds it held returns `Busy = 32` and changes nothing.
- **Fork.** The hold word carries the process id of the holder, as `OxiDrbg` does. A handle no call held at the fork works in the child as in the parent: its state has no entropy, and parent and child each continue the same message. A handle that a thread of the parent held at the fork is refused in the child with `InvalidInput = 5`, because its state may be half updated; the child frees it. A process id reused after the parent exits is not detected.
- **Wrong handle.** The header check tells apart the handle types that carry a header: the seven AES key handles, `OxiHash`, `OxiHmac` and `OxiShake`. Passing any other pointer is outside the contract, and the C types refuse it at compile time.
- **Reuse.** A handle computes one digest, one MAC or one output string. There is no reset.
- **Header.** `crates/oxicrypt-ffi/include/oxicrypt.h` declares the 30 functions and the three types, and its contract for each of the 47 lists every code with every cause, in check order. The `tools/doc-guard` test `hash_header_contracts_list_every_code` compares each contract with a table of the codes in this section.
- **ABI.** `OXI_ABI_VERSION` stays 4. Thirty lines are appended to `crates/oxicrypt-ffi/abi/v4.txt`; no existing line changes, and no status code is added.

### C functions: HMAC verification

```c
int oxi_hmac_sha256_verify(const uint8_t *key_ptr, uintptr_t key_len, const uint8_t *data_ptr, uintptr_t data_len, const uint8_t *mac);   /* 32 bytes */
int oxi_hmac_sha384_verify(/* same parameters */);     /* 48 */
int oxi_hmac_sha512_verify(/* same parameters */);     /* 64 */
int oxi_hmac_sha3_224_verify(/* same parameters */);   /* 28 */
int oxi_hmac_sha3_256_verify(/* same parameters */);   /* 32 */
int oxi_hmac_sha3_384_verify(/* same parameters */);   /* 48 */
int oxi_hmac_sha3_512_verify(/* same parameters */);   /* 64 */
int oxi_hmac_verify(OxiHmac *h, const uint8_t *mac, uintptr_t mac_len);
```

Eight functions in `crates/oxicrypt-ffi/src/hash.rs`, one for each one-shot HMAC function and one for the handle. Each follows the check order of "C functions: check order" and returns `0` only when the received MAC is the MAC of the message under the key. A received MAC that differs returns `TagMismatch = 22`, whose documented meaning is this condition. No function writes to caller memory, so none stages output: the computed MAC stays in the zeroizing local of `Hmac::verify` or `Hmac::verify_in_place` and is not copied into `oxicrypt-ffi`.

| Function | Codes, in order | Contract |
|---|---|---|
| The seven `oxi_hmac_<hash>_verify` | 10 (`key_ptr` or `mac` NULL), 5 (`data_ptr` NULL with `data_len` above 0; a length or range out of range), 1, 6, 1 (the module leaves the operational state before the key is set or, for HMAC-SHA-256, the message is absorbed), 5 (`key_len` under 14 or over 65,536; an HMAC-SHA-256 message past the length bound), 1 (release check), 22, 0 | `mac` is a required pointer to the pairing's full MAC length, the length the one-shot function of the same name writes. The three input ranges may share bytes: nothing is written. The release check is made before either answer, so a module that has failed returns 1 and neither 22 nor 0. |
| `oxi_hmac_verify` | 10 (`h` or `mac` NULL), 5 (`mac_len` out of range; header; `mac` shares a byte with the handle), 1, 5 (process), 32, 5 (already finalized), 5 (`mac_len` is not the handle's MAC length), 1 (the module leaves the operational state before the MAC is computed), 5 (message past the length bound), 1 (release check), 22, 0 | Takes the place of `oxi_hmac_finalize` on a handle whose message is complete. Codes up to and including the `mac_len` test leave the handle as it was. After that test, the handle is finalized whatever the result: its object is zeroized, and only `oxi_hmac_free` accepts it. A `mac_len` other than the MAC length is refused and not answered with 22, because no truncated MAC is verified. |

- **Header.** `crates/oxicrypt-ffi/include/oxicrypt.h` declares the eight functions, and its contract for each lists every code with every cause, in check order. `hash_header_contracts_list_every_code` holds them to the table above. The documented meaning of `TagMismatch = 22` names an HMAC that does not verify.
- **ABI.** `OXI_ABI_VERSION` stays 4. Eight lines are appended to `crates/oxicrypt-ffi/abi/v4.txt`; no existing line changes, and no status code is added.
- **Row checks.** The C integration `Makefile` holds the tables of `test_buffer_contract` and `test_hash_order_of_checks` to the functions of this family that return a code, which it selects by a pattern, and requires 44 of them. The seven `oxi_hmac_<hash>_verify` functions match the pattern as it stands. `oxi_hmac_verify` does not, and the pattern is widened to match it. The two tables gain a row for each of the eight, the required number becomes 52, and the counts the two C tests hold themselves move with it. `oxi_hmac_verify` takes a handle, so it also gains a row in `test_key_handle_kind_checked`.
- **Timing.** `tools/ct-validation` has the target `hmac_verify`, which times `Hmac::verify` for HMAC-SHA-256 in two classes, the right MAC and one that differs in its first byte, and the control `hmac_verify_leaky` under `fixture`, which compares with an early exit and must be reported as a leak. The comparison's own target and control are those of `prd/module.md`.
- **Fuzzing.** The eight functions are in the fuzz target of the family, and the coverage mode of its runner counts them with the 47: its function pattern matches all eight names.

### Rust counterparts in the `oxicrypt` crate

| C function | Rust counterpart |
|---|---|
| `oxi_hmac_sha256_verify` … `oxi_hmac_sha3_512_verify` | `Module::hmac_sha256_verify`, `hmac_sha384_verify`, `hmac_sha512_verify`, `hmac_sha3_224_verify`, `hmac_sha3_256_verify`, `hmac_sha3_384_verify`, `hmac_sha3_512_verify`, each `pub fn hmac_sha256_verify(self, key: &[u8], data: &[u8], mac: &[u8; SHA256_LEN]) -> Result<(), Error>`. A MAC that does not verify is the `Error` variant the crate returns for `TagMismatch = 22`, as `Module::aes_cmac_verify` returns it. |
| `oxi_hmac_verify` | `Hmac::verify(self, mac: &[u8]) -> Result<(), Error>`. It consumes the object, as `Hmac::finalize` does. A `mac` whose length is not `mac_len()` is `Error::InvalidInput`, reported after the module state. |
| `oxi_sha224` … `oxi_sha3_512` | `Module::sha224`, `sha256`, `sha384`, `sha512`, `sha512_224`, `sha512_256`, `sha3_224`, `sha3_256`, `sha3_384`, `sha3_512`, each `pub fn sha256(self, data: &[u8]) -> Result<[u8; SHA256_LEN], Error>`. `sha256` and `sha384` exist; eight are added, with a `_LEN` constant each. Beside each, an into twin: `Module::sha224_into`, `sha256_into`, `sha384_into`, `sha512_into`, `sha512_224_into`, `sha512_256_into`, `sha3_224_into`, `sha3_256_into`, `sha3_384_into`, `sha3_512_into`, each `pub fn sha256_into(self, data: &[u8], out: &mut [u8; SHA256_LEN]) -> Result<(), Error>`. The by-value forms are documented for public input only. |
| `oxi_hmac_sha256` … `oxi_hmac_sha3_512` | `Module::hmac_sha256`, `hmac_sha384`, `hmac_sha512`, `hmac_sha3_224`, `hmac_sha3_256`, `hmac_sha3_384`, `hmac_sha3_512`, each `pub fn hmac_sha256(self, key: &[u8], data: &[u8], mac_out: &mut [u8; SHA256_LEN]) -> Result<(), Error>`. |
| `oxi_shake128`, `oxi_shake256` | `Module::shake128`, `Module::shake256`: `pub fn shake128(self, data: &[u8], out: &mut [u8]) -> Result<(), Error>`. |
| The ten `OxiHash` constructors | `Module::hash(self, kind: HashKind) -> Result<Hash, Error>`, `HashKind` an enum of the ten digests. |
| `oxi_hash_update`, `oxi_hash_finalize`, `oxi_hash_free` | `Hash::update(&mut self, data: &[u8]) -> Result<(), Error>`, `Hash::finalize(self, out: &mut [u8]) -> Result<(), Error>`, `Drop`. `Hash::digest_len(&self) -> usize` reports the length `finalize` writes. |
| The seven `OxiHmac` constructors | `Module::hmac(self, kind: HmacKind, key: &[u8]) -> Result<Hmac, Error>`. |
| `oxi_hmac_update`, `oxi_hmac_finalize`, `oxi_hmac_free` | `Hmac::update`, `Hmac::finalize(self, mac_out: &mut [u8]) -> Result<(), Error>`, `Drop`, `Hmac::mac_len`. |
| `oxi_shake128_new`, `oxi_shake256_new` | `Module::shake(self, kind: ShakeKind) -> Result<Shake, Error>`. |
| `oxi_shake_update`, `oxi_shake_squeeze`, `oxi_shake_free` | `Shake::update(&mut self, data: &[u8]) -> Result<(), Error>`, `Shake::squeeze(&mut self, out: &mut [u8]) -> Result<(), Error>`, `Drop`. |

Each wrapper calls its C function and returns the `Error` variant of the code it gets, so the service, the checks and the refusals are those of the C function. `Hash`, `Hmac` and `Shake` own their handle, free it on drop, implement neither `Clone` nor `Copy`, and print no state through `Debug`. Their methods take `&mut self` or `self`, so safe Rust cannot reach `Busy = 32`, and `finalize(self)` makes a call after finalize a compile error. Every wrapper passes one request to one C call, as `Drbg::generate` does: `Shake::squeeze`, `Module::shake128` and `Module::shake256` return `Error::OutputTooLong` for more than 65,536 bytes, and a wrapper that writes into caller storage zeroizes that storage on any error. The wrapped list in `oxicrypt/src/lib.rs`, `oxicrypt/src/sys.rs`, `oxicrypt/src/sys_inventory.rs` and the counts in `oxicrypt/tests/pins.rs` gain the 30 functions and the 15 one-shot functions that had no wrapper; the ten into twins call the C functions the by-value forms call. The same four files hold the eight verification functions. The rustdoc of each `hmac_<hash>` method and of `Hmac::finalize` names the verify method beside it as the way to check a received MAC, and says that a caller who compares MACs itself uses `Module::secret_eq`.

### Documentation and inventories

- `docs/llm-api-manifest/llm-api.yaml` gains an entry, with its error variants, for every public item this change adds or whose contract it changes, among them `HmacSha384::new`, `Shake256::new`, `shake256`, `finalize_into` on each type and the 47 C functions. `coverage-baseline` loses the 20 lines of `oxicrypt-sha`, the two of `oxicrypt-hmac` (`struct Hmac`, `trait BlockHash`) and the SHAKE lines of `oxicrypt-xof`, `self_test_128` and `self_test_256` among them.
- `scripts/check-lama-coverage.ts` counts the new guarded functions in its guard sweep.
- `docs/c-api-design.md`, `docs/api.md`, `docs/usage.md` and `README.md` describe the streaming handles and the SHAKE functions. The rustdoc of each service says it is refused whenever the module is not operational, the error state included.
- The documentation of three codes is widened to cover this family, in `OxiResult` (`crates/oxicrypt-ffi/src/error.rs`), in the header and in `oxicrypt::Error`: `InvalidInput` names a hash, HMAC or SHAKE handle of another type or kind, a finalized handle, a handle in use at a fork, a short HMAC key and a message past the length bound; `OutputTooLong` names a SHAKE request above 65,536 bytes; `Busy` names a hash, HMAC or SHAKE handle in use, beside the DRBG handle.
- `CHANGELOG.md` records each change under `[Unreleased]`, the breaking ones marked.
- `ROADMAP.md` loses its entry on zeroizing block copies and the message schedule in `oxicrypt-sha`, gains the lines this document names, and its Keccak SIMD entry states what remains (an eight-way permutation, which is a new operation) and keeps its design link, without a pointer to a closed issue. Its entry on ARMv8 paths says that each arrives by the steps of "Adding an implementation" in `prd/module.md`. It gains a line for the ML-DSA review: a self-test of the batched matrix expansion and the way that expansion is selected, before `accel-keccak` of `oxicrypt-ml-dsa` may be on in the validated configuration.
- `docs/design/avx2-keccak.md`, the crate documentation of `oxicrypt-sha-accel` and `oxicrypt-keccak-accel` and the comments at the dispatch sites are brought into agreement with this document and `prd/module.md`: the accelerated code is compiled in, selected by the acceleration setting, self-tested at power-up and part of the validated configuration.

### Acceleration: implementations, probes and dispatch

The acceleration setting, its interfaces, the list type `Implementation`, the shape of an accelerated implementation's module, the rule by which a dispatch site decides and the rules for probes are in `prd/module.md`. This section states what is this family's own.

| Operation | Implementations, in dispatch order | List name and module of each accelerated one |
|---|---|---|
| SHA-256 compression, used by SHA-224, SHA-256 and everything built on them | The SHA extensions of x86-64; portable (`compress256_portable`) | `sha-ni`, `oxicrypt_sha_accel::sha_ni` |
| Four-way Keccak-p[1600, 24], used by `Sponge4` | AVX2; portable (`keccak_f1600` on each state) | `keccak-avx2`, `oxicrypt_keccak_accel::avx2` |

SHA-1, the SHA-512 family, and the single-state permutation `keccak_f1600` that SHA-3 and SHAKE use have one implementation each and no dispatch site.

- **The list.** `oxicrypt_sha::IMPLEMENTATIONS` holds one entry for each implementation the table names, in its order.
- **The modules.** `sha_ni` holds `available`, `tested`, `self_test` and the serving function `compress256(state: &mut [u32; 8], block: &[u8; 64]) -> bool`. `avx2` holds the same three and the serving function `permute_x4(states: &mut [[u64; 25]; 4]) -> bool`. They replace the crate-level `sha256_compress_available`, `sha256_compress`, `keccak_f1600_x4_available` and `keccak_f1600_x4`.
- **The dispatch sites** `sha256::compress256` and `Sponge4::permute4` follow the rule of `prd/module.md`, once per compression or four-way permutation.
- **Cost.** The benchmark record of "Zeroization inside the hash code" holds SHA-256 and HMAC-SHA-256 with the setting off and with it on, before and after the change.

**Probes.** Each decision is the pure function of the words read that `prd/module.md` requires, tested by `probe_decisions_match_recorded_words`.

- `sha_ni::available` requires CPUID leaf 7 to exist and the SSE2, SSSE3, SSE4.1 and SHA bits to be set. It makes no operating-system check: the instructions use only the SSE register state, which every x86-64 operating system saves and restores.
- `avx2::available` requires leaf 7 and the SSE2, AVX and AVX2 bits, and in addition that the operating system has enabled the AVX register state: the OSXSAVE bit (leaf 1, ECX bit 27) is set, and `XGETBV` with index 0 reports bits 1 and 2, the SSE and AVX state, both set. A processor whose operating system has not enabled that state reports the instructions and faults when they run. The check is a fix to releases through 0.28.0 and affects only builds that set the `accel-keccak` feature. The `XGETBV` call is one new `unsafe` block, reached only after the OSXSAVE bit is read, with a `SAFETY` comment that says so. Its recorded words include a processor with AVX2 whose OSXSAVE bit is clear and one whose `XGETBV` word lacks bit 2, so the refusing branch is tested on a runner whose operating system has enabled the state.

### Acceleration: self-tests

`prd/module.md` rules that each listed implementation has one entry in its crate's `KATS` that runs it, and states what such an entry does on a processor that lacks the instructions and on a mismatch, where it stands in the list, and how it is tested. This family's entries are these.

| Entry | What it runs |
|---|---|
| SHA-256 compression, one entry per implementation | The message of the SHA-256 CAST, padded as FIPS 180-4 §5.1.1 specifies and recorded as whole blocks. Starting from the initial hash value, the entry calls its implementation on each block and compares the eight words with the CAST's digest. The message is longer than one block, so the chaining between blocks is tested. |
| Four-way permutation, one entry per implementation | Four SHAKE128 computations at once through `Sponge4<168>`, on four different messages of one length above the rate, each squeezed to one length above the rate. Each of the four outputs is compared whole with its vector. The first vector is that of the SHAKE128 CAST; the other three come from the independent generator, anchored on the first. |

- **The four-way entries run `Sponge4`'s own code.** The absorb, pad and squeeze code of `Sponge4` is written once, in crate-private functions that take the four-way permutation as a parameter. `absorb_4`, `finalize_4` and `squeeze_4` call them with `permute4`, the dispatch site; each entry calls them with its implementation. The code a caller of `Sponge4` reaches is therefore the code the entries test, with each permutation.
- **Not token-form CASTs.** These entries are not among the 24 CASTs that `family_casts_call_the_token_forms` reads. Those 24 run through the dispatch sites.
- **The totals.** The 24 CASTs stand in three lists: the eleven hash CASTs in `oxicrypt_sha::KATS`, the two SHAKE CASTs in `oxicrypt_xof::KATS` and the eleven HMAC CASTs in `oxicrypt_hmac::KATS`. The total of `oxicrypt_sha::KATS` is its eleven plus one entry per listed implementation, by the rule of Counts in `prd/module.md`.
- **The minimum under IG 10.3.A.** GeneralNote1, quoted in `prd/module.md`, asks for a separate self-test of each implementation of a single algorithm. The algorithm with more than one implementation is SHA-256, through its compression function; SHA-224 and the HMAC pairings over the two hashes add no further implementation of their own, since they call the same compression. Resolution 3 asks that each Keccak-p permutation implementation be self-tested through a FIPS 202 or SP 800-185 function; SHAKE128 on the four-way permutation is that. The minimum is therefore one known-answer test on each accelerated implementation the processor can run, beside the existing CASTs, which test the portable ones at power-up. The entries for the portable implementations go beyond that minimum, by the ruling in `prd/module.md`.

### Acceleration: zeroization

The rule, the functions `zeroize_m128` and `zeroize_m256`, the test `accelerated_code_keeps_working_values_in_a_zeroized_aggregate` and the limit on register contents are in `prd/module.md`. For this family:

- The accelerated SHA-256 compression holds the message words, the working values and the saved chaining value in the aggregate, and the accelerated permutation holds its four interleaved states and its per-round scratch there.
- The helpers that take these values by value in releases through 0.28.0, `rounds4` and `schedule` of `oxicrypt-sha-accel` among them, take the aggregate by reference.
- `oxicrypt-sha-accel` and `oxicrypt-keccak-accel` gain a dependency on `oxicrypt-zeroize`.
- Open risk R3 lists the stack slots of the accelerated functions with those of the portable ones.

### Acceleration: build

- **Features.** The cargo features `accel-sha` and `accel-keccak` of `oxicrypt-sha` are removed, and its dependencies on `oxicrypt-sha-accel` and `oxicrypt-keccak-accel` are unconditional, by the rule of `prd/module.md`, which also states the CI jobs, the validated configuration and the ACVP runs under both settings.
- **`oxicrypt-ml-dsa`.** Its feature `accel-keccak` forwarded to the feature of `oxicrypt-sha` that is removed. It becomes a feature of that crate alone, `accel-keccak = []`, default off, and still chooses at compile time between its batched and its scalar matrix expansion, exactly as in releases through 0.28.0. That manifest line and the comment above it are the whole edit to the crate. With the feature on, the batched expansion calls `Sponge4`, which follows the acceleration setting. The feature is off in the validated configuration, as one line of the definition, until the ML-DSA review adds a self-test of the batched expansion and decides how it is selected (Open risk R8).
- **The validated build.** `validated_build_matches_its_definition`, of `prd/module.md`, is the check that fails a validated build with `fault-injection` on.
- **A later implementation** of either operation arrives by the steps of "Adding an implementation" in `prd/module.md`.

## States and transitions

| State | Event | Result |
|---|---|---|
| Power-off, or error, or integrity unverified | Any constructor that reads the module state, one-shot function or C function except `_free` | `Error::NotOperational`, C code 1. No output. State unchanged. |
| Self-test, on the thread running the self-tests | A CAST of this family | A hash or HMAC CAST runs through `new_internal` and the proof-token forms, with a token taken at its entry. A SHAKE CAST runs through `new_internal`, `update`, `finalize` and the public `squeeze`, and takes no token. A mismatch returns `SelfTestFailure` and the module enters its error state. |
| Self-test, any thread | A public constructor or one-shot function, any C function except `_free` | `Error::NotOperational`, C code 1. |
| Self-test, any other thread | `new_internal`, or the entry check of an output method | `Error::NotOperational`. |
| Self-test or operational, any thread | `update`, `absorb`, `absorb_4`, and `finalize` of a SHAKE object, on an existing object | Absorbs, or pads. |
| Error, integrity unverified or power-off | `update`, `absorb`, `absorb_4`, and `finalize` of a SHAKE object, on an existing object | Nothing is compressed or permuted. The object is zeroized and refused. |
| Operational | `sha1`, `Sha1::new` | `Error::AlgorithmRestricted { service: Service::Sha1 }` in every profile. |
| Operational | A service the profile does not admit | `Error::AlgorithmRestricted`, C code 6. |
| Operational | A service the profile admits | Runs. Success is the indicator. |
| Operational, object or handle exists, then the module enters its error state | `finalize_into`, `finalize`, `squeeze`, `into_reader`, `Shake128Reader::squeeze`, `Shake256Reader::squeeze` | `Error::NotOperational` from the entry check, before any computation. Nothing is written. A consuming call drops and zeroizes the object. |
| Operational at the entry of an output call, error state before its release check | The same calls, the one-shot functions | `Error::NotOperational`. Every byte the call wrote is zeroized. |
| Operational, handle exists, then the module enters its error state | Any C handle function except `_free` | C code 1 at step 2. The handle is unchanged. A refusal at the release check of a finalize or squeeze leaves the handle finalized and zeroized. |
| Any | An object used through a proof-token form, `Sponge` or `Sponge4` | No module state is read by the output call. The enclosing service is responsible for the release check (Open risk R1). |
| Any | `_free` of a handle, drop of a Rust object | State zeroized and released. |
| Hash object: absorbing | `update` within the bound | Absorbing. |
| Hash object: absorbing | `update` past the bound (SHA-1, SHA-2) | Refused: chaining value and buffer zeroized. |
| Hash object: absorbing or refused | `finalize_into` | Consumed. Digest, or, when refused, `Error::InvalidInput`, or `Error::NotOperational` when an update refused it for the module state. Nothing written. |
| SHAKE object: absorbing | `update` | Absorbing. |
| SHAKE object: absorbing | `finalize`, `into_reader`, first `oxi_shake_squeeze` | Squeezing. |
| SHAKE object: absorbing | `squeeze` | Refused. `Error::InvalidInput`. |
| SHAKE object: absorbing or refused | `squeeze_with`; `Sponge4::squeeze_4` out of phase or with unequal lengths; a hidden SP 800-185 form whose core refuses | State zeroized, output filled with zeros, module in its error state. |
| SHAKE object: squeezing | `squeeze` | Squeezing. Next bytes of the output. |
| SHAKE object: squeezing | `update`, `finalize` | Refused: state zeroized. |
| SHAKE object: refused | `squeeze` | `Error::InvalidInput`, or `Error::NotOperational` when an update or `finalize` refused it for the module state. Nothing written. |
| `Hmac` from `empty`: unkeyed | `set_key` | Keyed, or the error of `new` and still unkeyed. |
| `Hmac` from `empty`: unkeyed | `update`, any finalize | Refused; `Error::InvalidInput` from the finalize. |
| `Hmac` or hash object: any | `finalize_in_place` | MAC or digest written, or the error; the object is zeroized and refused either way. |
| `Hmac`: keyed | `verify` | The object is consumed. `Ok(())` for the right MAC, `MacError::Mismatch` for any other, `MacError::Module` for a refusal. Nothing is written. |
| `Hmac`: keyed | `verify_in_place` | The same answers; the object is zeroized and refused whatever the answer. |
| The module fails while a MAC is verified | The release check of `verify` or `verify_in_place` | `MacError::Module(Error::NotOperational)`, C code 1, in place of either answer. |
| `OxiHmac` handle: live | `oxi_hmac_verify` | `0` or `TagMismatch = 22`, and the handle is finalized; a refusal up to the `mac_len` test leaves it live. |
| C handle: live | `update` | Live. |
| C handle: live | `finalize` reaching the length-bound test | Finalized. |
| C handle: finalized | `update`, `finalize`, `squeeze` | `InvalidInput = 5`. An `OxiShake` is finalized only once the module is not operational, so its calls return `NotOperational = 1` first. |
| C handle: held by another call | Any function except `_free` | `Busy = 32`. Unchanged. |
| C handle: held by a parent thread at fork, in the child | Any function except `_free` | `InvalidInput = 5`. |
| Self-test | The implementation entries of "Acceleration: self-tests" | Each runs its implementation and marks it tested, or returns success without computing where the processor lacks it, as `prd/module.md` states. |
| Any | A call that reaches `compress256` or `Sponge4::permute4` | The implementation that the setting and the tested states select, by the rule of `prd/module.md`; the portable one until the setting is stored. |

## Failure paths

| Failure | Caller's data | Result |
|---|---|---|
| Module not operational at entry | Output unwritten | `Error::NotOperational`; C `NotOperational = 1` |
| Service not admitted by the profile, standalone SHA-1 in every profile | Output unwritten | `Error::AlgorithmRestricted`; C `AlgorithmRestricted = 6` |
| HMAC key under 14 bytes or over 65,536 bytes (`Hmac::new`, `Hmac::set_key`, the 14 C HMAC functions that take a key) | Output and `*out` unwritten; no keyed state built | `Error::InvalidInput`; C `InvalidInput = 5` |
| Message past the SHA-1 or SHA-2 length bound | Output unwritten; chaining value zeroized | `Error::InvalidInput` from `finalize_into`, `finalize`, `finalize_into_with`, `finalize_in_place`, `Hmac::finalize_into` and the one-shot functions; C `InvalidInput = 5` from `oxi_hash_finalize`, `oxi_hmac_finalize` and the one-shot functions |
| The same, through the by-value `finalize_with` | An all-zero array is returned | The module enters its error state; every later state check refuses |
| Module in its error state, integrity unverified or power-off when an object absorbs or a SHAKE object is finalized | Object zeroized and refused; nothing compressed | `Error::NotOperational` from an output call that returns `Result`, its `current` field holding the state the refusing read found. From a hidden form that returns nothing (`finalize_with`, `squeeze_with`, `Sponge4::squeeze_4`): an all-zero output and a module in its error state |
| SHAKE or sponge call out of order, through a form that returns `Result` (`Sponge::squeeze`, `Shake128::squeeze`, `Shake256::squeeze`, `into_reader`, the public SP 800-185 forms) | Output unwritten; state zeroized | `Error::InvalidInput` |
| The same, or `Sponge4` inputs or outputs of unequal length, through a hidden form that returns nothing (`squeeze_with`, `Sponge4::squeeze_4`, the fourteen hidden SP 800-185 forms) | Output filled with zeros; state zeroized | The module enters its error state; every later state check refuses |
| `Hmac` from `empty` used before `set_key`, or keyed twice | Output unwritten | `Error::InvalidInput` |
| The received MAC is not the MAC of the message under the key | Nothing is written; the computed MAC is zeroized | `MacError::Mismatch`; C `TagMismatch = 22` |
| `oxi_hmac_verify` given a `mac_len` that is not the handle's MAC length | Nothing is written; the handle stays live | `InvalidInput = 5` |
| Any refusal of `finalize_into`, met by a verify function | Nothing is written; the computed MAC, if any, is zeroized | The same error inside `MacError::Module`; the same C code |
| Module leaves the operational state between the entry of an output call and its release check | Rust: every byte the call wrote is zeroized. C: output unwritten; staged result zeroized | `Error::NotOperational`; C `NotOperational = 1` |
| C: required pointer NULL (a handle, key bytes, any output, a constructor's `out`) | Output unwritten | `NullPointer = 10` |
| C: data pointer NULL with a non-zero length, length above `isize::MAX`, range past the top of the address space, output or handle sharing a byte with another range, handle of another type | Output unwritten; handle unchanged | `InvalidInput = 5` |
| C: handle held by another call | Output unwritten; handle unchanged | `Busy = 32` |
| C: handle held by a parent thread at fork | Output unwritten | `InvalidInput = 5` |
| C: call on a finalized handle, update after squeeze | Output unwritten | `InvalidInput = 5` |
| C: output capacity below the digest or MAC length | Output unwritten; handle unchanged | `BufferTooSmall = 11` |
| C: SHAKE request above 65,536 bytes | Output unwritten; handle unchanged | `OutputTooLong = 12` |
| C: no memory for a handle or a staged SHAKE output | Output and `*out` unwritten; handle unchanged | `Internal = 255` |
| C constructor: profile refusal, short key, or module leaving the operational state, after the handle is allocated | `*out` unwritten; allocation zeroized and released | `AlgorithmRestricted = 6`, `InvalidInput = 5`, `NotOperational = 1` |
| `oxicrypt` crate: SHAKE request above 65,536 bytes | Output zeroized | `Error::OutputTooLong` |
| CAST mismatch | No service output | `SelfTestFailure`; the module enters its error state |
| Mismatch in an implementation self-test, a processor that cannot run an accelerated implementation, or a list without an implementation's entry | As `prd/module.md` states for every implementation | As `prd/module.md` states |
| The operating system has not enabled the AVX register state | `avx2::available` is false; `avx2::permute_x4` returns `false` with the four states untouched | No error; `Sponge4::permute4` runs `keccak_f1600` on each state |

## Numbers

| Number | Value | Derivation | Load it is sized for |
|---|---|---|---|
| Digest and MAC lengths | 20, 28, 32, 48, 64, 28, 32 bytes (SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/224, SHA-512/256); 28, 32, 48, 64 (SHA3-224 to SHA3-512) | FIPS 180-4 §1 Figure 1; FIPS 202 §6.1 | Every output buffer and `_LEN` constant |
| Block size `B` | 64 bytes (SHA-1, SHA-224, SHA-256); 128 (SHA-384, SHA-512, SHA-512/224, SHA-512/256); 144, 136, 104, 72 (SHA3-224 to SHA3-512, the rate) | FIPS 180-4 §1 Figure 1; FIPS 202 §6.1 with rate = 1600 − 2 × digest bits | HMAC key padding; CAST message lengths |
| SHAKE rates | 168 bytes (SHAKE128), 136 (SHAKE256) | FIPS 202 §6.2: capacity 256 and 512 bits of 1600 | SHAKE CAST lengths |
| Minimum HMAC key | 14 bytes | 112 bits (IG C.D Additional Comment 1; SP 800-131A Rev. 2 §10) ÷ 8 | `Hmac::new`, `Hmac::set_key`, 14 C functions |
| HMAC CAST key | 14 bytes | The smallest approved key length (ISO/IEC 19790 [10.29]; IG 10.3.A GeneralNote5) | Eleven CASTs |
| HMAC CAST message | at least 28 bytes | Twice the 112-bit key strength = 224 bits: the rule of IG 10.2.A Resolution 2, written for the integrity test and applied here as a rule 2 call | Eleven CASTs |
| Hash CAST message | at least 65 bytes; 129 for the SHA-512 family; rate + 1 for SHA-3 and SHAKE | One byte more than a block | 13 CASTs |
| SHAKE CAST output | at least 169 bytes (SHAKE128), 137 (SHAKE256) | One byte more than the rate | Two CASTs |
| CAST vectors with a recorded source | all: a published NIST case of the required shape, or the independent generator, anchored on a NIST-issued case for the same function | `scripts/gen-hash-cast-vectors.py --check` reproduces the anchor of each of the eleven HMAC variants and finds the recorded file unchanged; the compiled constants match in `oxicrypt-sha`, `oxicrypt-xof` and `oxicrypt-hmac` | The CASTs of the family |
| Length bound (largest accepted message), SHA-1, SHA-224, SHA-256 | 2^61 − 1 bytes | Less than 2^64 bits (FIPS 180-4) is at most 2^64 − 8 bits in whole bytes | A `u64` byte counter |
| Length bound, SHA-512 family | 2^64 − 1 bytes | Capacity of the `u64` byte counter; the standard allows up to 2^128 − 1 bits | A `u64` byte counter |
| Length bound, HMAC over SHA-1 and SHA-2 | The hash's length bound less `B` bytes | FIPS 198-1 §2.3; the padded key is the first block of the inner hash | The same counter |
| Length bound, SHA-3, SHAKE, HMAC over SHA-3 | none | FIPS 202 sets none; FIPS 198-1 §2.3 gives 2^B − 8B bits with B = 72 at the least, above any length a counter of the module can hold | No counter |
| Test counter start | 2^61 − 65 bytes with 63 buffered; 2^64 − 129 with 127 buffered | Length bound less one block; the remainder modulo the block size; set through `preset_message_len` under `fault-injection` | `length_bound_refuses_without_digest` |
| SHAKE output per C call | 65,536 bytes | The size the staging buffer is capped at, equal to the DRBG's per-request cap of the same interface. It is not a security bound: further calls continue the output. | One staging allocation |
| Minimum truncated MAC a caller may keep | 32 bits | IG C.D Additional Comment 4 | Security Policy rule |
| Handle header | 8 bytes: `u32` kind, `u32` magic | As the AES key handles | Three handle types |
| Handle magic | `0x4F58_4853`, `0x4F58_484D`, `0x4F58_5846` | ASCII "OXHS", "OXHM", "OXXF"; distinct from the AES key magic `0x4F58_4B48` | A compile-time assertion that the four differ |
| Self-tests in `oxicrypt_sha::KATS` | The 24 CASTs plus one per entry of `oxicrypt_sha::IMPLEMENTATIONS` | The rule of Counts in `prd/module.md`; no figure is written | `kats_hold_one_entry_per_implementation` |
| Four-way self-test lengths | at least 169 bytes of message and of output per stream | One byte more than the SHAKE128 rate | Every four-way entry |
| C functions | 17 existing, 30 added, 47 | 10 digest and 7 HMAC one-shots; 2 SHAKE one-shots, 19 constructors, 4 update and finalize functions for hash and HMAC, 2 update and squeeze functions for SHAKE, 3 free: 2 + 19 + 4 + 2 + 3 = 30 | Header, `abi/v4.txt`, fuzz coverage |
| CASTs of the family | 24 | 11 hash, 2 SHAKE, 11 HMAC | Power-up |
| HMAC verification functions in C | 8 | 7 one-shot, one for each pairing the C interface has, and 1 on a handle | Header, `abi/v4.txt`, fuzz coverage |
| Received MAC a verify function accepts | The pairing's full length, `L` bytes | No truncated HMAC is a service (IG C.D Additional Comment 2) | `Hmac::verify`, the 8 C functions |
| ABI number | 4 | Functions are added; none is removed or changed (`abi/v4.txt` header) | Library name and `oxi_abi_version` |

## Platform behaviour relied on

| Behaviour | Confirmed by |
|---|---|
| `oxicrypt_zeroize::zeroize` writes are not removed by the compiler | The crate's own tests, and the fault-injection check that `rbg::wipe_and_free` leaves an allocation reading as zero |
| A value the compiler holds in a register or a spill slot is outside what source code can wipe | Not relied on as a guarantee: stated as a limit in the Security Policy; Open risk R3 measures it |
| One `Acquire` load of the module's state word per absorbing call is cheap enough for the loops that call `update` | Not yet measured: Open risk R5 and the benchmark record |
| `slice::first_chunk` and `as_chunks` borrow fixed-size blocks without copying | Rust standard library documentation; the pinned toolchain compiles them (probe: the build) |
| A const-generic assertion in an inline `const` block fails compilation of an invalid instantiation | The test `sha3_rejects_other_parameters`, a compile-fail test |
| `fork` copies the hold word with the holder's process id, and `oxicrypt_platform::process_id` differs between parent and child | The fork tests of `OxiDrbg`, which rely on the same two facts |
| A compare-and-exchange on an `AtomicU64` is available on every supported target | The `OxiDrbg` hold, built for the same targets |
| The AVX register state is usable only when the operating system has enabled it, which OSXSAVE and `XGETBV` report | The processor manuals. `probe_decisions_match_recorded_words` runs both answers of the check; `probes_agree_with_the_standard_library` compares the probe with the standard library's detection, which makes the same check |
| Every x86-64 operating system saves and restores the SSE register state | The x86-64 calling conventions pass floating-point arguments in it. Not probed |
| Each accelerated implementation of this family computes the same function as the portable one of its operation | The oracle tests of `oxicrypt-sha` and `oxicrypt-keccak-accel`, which compare each pair state for state on chained blocks and on random states, and the implementation self-tests |

## Parity with the existing surface

The columns are the checks the new functions make. A cell describes the function before this change; every row marked "in scope" reads Y or n/a in every column when the change lands.

- **Gate:** the entry gate, module state then profile, and standalone SHA-1 refused.
- **Release:** the state checks of this document: the state read of an absorbing call, and the entry check and release check of a call that writes output.
- **Order:** an out-of-order call is a compile error or returns an error or, from a hidden form that returns nothing, yields a zero-filled output and a module in its error state; it never panics and is never checked in debug builds only.
- **Bounds:** the length bound, the 14-byte key minimum, equal lengths for `Sponge4`, and the type parameters are enforced; a probe reports an implementation only when the processor and the operating system can run it.
- **Wiped:** no block copy, schedule, working variable, scratch or staging value is left unzeroized.
- **Into:** the output is written into caller storage, or an into form exists beside the by-value form.
- **C checks:** span, disjointness, staging and the check order of this document, with every code in the header contract.
- **Rust:** the `extern "C"` function has a counterpart in the `oxicrypt` crate.
- **CAST:** the self-test meets the vector rules of this document, and every implementation behind a dispatch site has an entry that calls it directly.

For the rows marked out of scope, N records that the check has not been shown to hold, because the functions are not reviewed here.

| Function | Gate | Release | Order | Bounds | Wiped | Into | C checks | Rust | CAST | Disposition |
|---|---|---|---|---|---|---|---|---|---|---|
| `Sha224::new`, `Sha256::new`, `Sha384::new`, `Sha512::new`, `Sha512_224::new`, `Sha512_256::new`, `Sha3_224::new_224`, `Sha3_256::new_256`, `Sha3_384::new_384`, `Sha3_512::new_512` | Y | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | consistent |
| `Sha1::new` | N | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | in scope |
| `Sha1::new_internal`, `Sha224::new_internal`, `Sha256::new_internal`, `Sha256::new_with`, `Sha384::new_internal`, `Sha512::new_internal`, `Sha512::new_with`, `Sha512_224::new_internal`, `Sha512_256::new_internal` | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | consistent |
| `Sha3::new_internal` | n/a | n/a | n/a | N | n/a | n/a | n/a | n/a | n/a | in scope |
| `Sha1::update`, `Sha224::update`, `Sha256::update`, `Sha384::update`, `Sha512::update`, `Sha512_224::update`, `Sha512_256::update` | n/a | N | Y | N | N | n/a | n/a | n/a | n/a | in scope |
| `Sha3::update` | n/a | N | Y | n/a | N | n/a | n/a | n/a | n/a | in scope |
| `Sha1::finalize`, `Sha224::finalize`, `Sha256::finalize`, `Sha384::finalize`, `Sha512::finalize`, `Sha512_224::finalize`, `Sha512_256::finalize`, `Sha3::finalize` | n/a | N | Y | N | N | N | n/a | n/a | n/a | in scope |
| `Sha1::finalize_with`, `Sha224::finalize_with`, `Sha256::finalize_with`, `Sha384::finalize_with`, `Sha512::finalize_with`, `Sha512_224::finalize_with`, `Sha512_256::finalize_with`, `Sha3::finalize_with` | n/a | n/a | Y | N | N | N | n/a | n/a | n/a | in scope |
| `sha1` | N | N | n/a | N | N | N | n/a | n/a | n/a | in scope |
| `sha224`, `sha256`, `sha384`, `sha512`, `sha512_224`, `sha512_256`, `sha3_224`, `sha3_256`, `sha3_384`, `sha3_512` | Y | N | n/a | N | N | N | n/a | n/a | n/a | in scope |
| `sha1::self_test`, `sha224::self_test`, `sha256::self_test`, `sha384::self_test`, `sha512::self_test`, `sha512_t::self_test_224`, `sha512_t::self_test_256`, `sha3::self_test_224`, `sha3::self_test_256`, `sha3::self_test_384`, `sha3::self_test_512` | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | N | in scope |
| `keccak_f1600` | n/a | n/a | n/a | n/a | N | n/a | n/a | n/a | n/a | in scope |
| `Sponge::new_internal`, `Sponge::new_with`, `Sponge4::new_internal`, `Sponge4::new_with` | n/a | n/a | n/a | N | n/a | n/a | n/a | n/a | n/a | in scope |
| `Sponge::absorb`, `Sponge::finalize`, `Sponge::squeeze` | n/a | N | N | n/a | Y | Y | n/a | n/a | n/a | in scope |
| `Sponge4::absorb_4`, `Sponge4::finalize_4`, `Sponge4::squeeze_4` | n/a | N | N | N | Y | Y | n/a | n/a | n/a | in scope |
| `Hmac::new` | Y | n/a | n/a | N | Y | n/a | n/a | n/a | n/a | in scope |
| `Hmac::new_internal` | n/a | n/a | n/a | n/a | Y | n/a | n/a | n/a | n/a | consistent |
| `Hmac::update` | n/a | N | N | Y | n/a | n/a | n/a | n/a | n/a | in scope |
| `Hmac::finalize` | n/a | N | N | N | Y | N | n/a | n/a | n/a | in scope |
| `Hmac::finalize_with` | n/a | n/a | N | N | Y | N | n/a | n/a | n/a | in scope |
| `BlockHash::block_new`, `BlockHash::block_update`, `BlockHash::block_finalize` | n/a | n/a | n/a | n/a | n/a | N | n/a | n/a | n/a | in scope |
| `self_test_sha1`, `self_test_sha224`, `self_test_sha256`, `self_test_sha384`, `self_test_sha512`, `self_test_sha512_224`, `self_test_sha512_256`, `self_test_sha3_224`, `self_test_sha3_256`, `self_test_sha3_384`, `self_test_sha3_512` | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | N | in scope |
| `Shake128::new`, `Shake256::new` | Y | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | consistent |
| `Shake128::new_internal`, `Shake128::new_with`, `Shake256::new_internal`, `Shake256::new_with` | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | consistent |
| `Shake128::update`, `Shake128::finalize`, `Shake256::update`, `Shake256::finalize` | n/a | N | N | n/a | Y | n/a | n/a | n/a | n/a | in scope |
| `Shake128::squeeze`, `Shake256::squeeze` | n/a | N | N | n/a | Y | Y | n/a | n/a | n/a | in scope |
| `Shake128::squeeze_with`, `Shake256::squeeze_with` | n/a | n/a | N | n/a | Y | Y | n/a | n/a | n/a | in scope |
| `shake128`, `shake256` | Y | N | n/a | n/a | Y | N | n/a | n/a | n/a | in scope |
| `self_test_128`, `self_test_256` | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | N | in scope |
| `CShake128::new`, `CShake128::update`, `CShake128::finalize`, `CShake128::squeeze`, `CShake128::squeeze_with`, `CShake256::new`, `CShake256::update`, `CShake256::finalize`, `CShake256::squeeze`, `CShake256::squeeze_with`, `cshake128`, `cshake256` | N | N | N | N | N | N | n/a | n/a | n/a | out of scope: SP 800-185 functions have their own review |
| `Kmac128::new`, `Kmac128::update`, `Kmac128::finalize_into`, `Kmac128::finalize_into_with`, `Kmac256::new`, `Kmac256::update`, `Kmac256::finalize_into`, `Kmac256::finalize_into_with`, `kmac128`, `kmac256`, `KmacXof128::new`, `KmacXof128::update`, `KmacXof128::finalize`, `KmacXof128::squeeze`, `KmacXof128::squeeze_with`, `KmacXof256::new`, `KmacXof256::update`, `KmacXof256::finalize`, `KmacXof256::squeeze`, `KmacXof256::squeeze_with`, `kmacxof128`, `kmacxof256` | N | N | N | N | N | N | n/a | n/a | n/a | out of scope: SP 800-185 functions have their own review |
| `TupleHash128::new`, `TupleHash128::update`, `TupleHash128::finalize_into`, `TupleHash128::finalize_into_with`, `TupleHash256::new`, `TupleHash256::update`, `TupleHash256::finalize_into`, `TupleHash256::finalize_into_with`, `TupleHashXof128::new`, `TupleHashXof128::update`, `TupleHashXof128::finalize`, `TupleHashXof128::squeeze`, `TupleHashXof128::squeeze_with`, `TupleHashXof256::new`, `TupleHashXof256::update`, `TupleHashXof256::finalize`, `TupleHashXof256::squeeze`, `TupleHashXof256::squeeze_with` | N | N | N | N | N | N | n/a | n/a | n/a | out of scope: SP 800-185 functions have their own review |
| `ParallelHash128::new`, `ParallelHash128::update`, `ParallelHash128::finalize_into`, `ParallelHash128::finalize_into_with`, `ParallelHash256::new`, `ParallelHash256::update`, `ParallelHash256::finalize_into`, `ParallelHash256::finalize_into_with`, `ParallelHashXof128::new`, `ParallelHashXof128::update`, `ParallelHashXof128::finalize`, `ParallelHashXof128::squeeze`, `ParallelHashXof128::squeeze_with`, `ParallelHashXof256::new`, `ParallelHashXof256::update`, `ParallelHashXof256::finalize`, `ParallelHashXof256::squeeze`, `ParallelHashXof256::squeeze_with` | N | N | N | N | N | N | n/a | n/a | n/a | out of scope: SP 800-185 functions have their own review |
| `self_test_cshake128`, `self_test_cshake256`, `self_test_kmac128`, `self_test_kmac256`, `self_test_kmacxof128`, `self_test_kmacxof256`, `self_test_tuplehash128`, `self_test_tuplehash256`, `self_test_parallelhash128`, `self_test_parallelhash256` | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | N | out of scope: SP 800-185 functions have their own review |
| `oxi_sha256`, `oxi_sha384` | Y | Y | n/a | n/a | N | Y | N | Y | n/a | in scope |
| `oxi_sha224`, `oxi_sha512`, `oxi_sha512_224`, `oxi_sha512_256`, `oxi_sha3_224`, `oxi_sha3_256`, `oxi_sha3_384`, `oxi_sha3_512` | Y | Y | n/a | n/a | N | Y | N | N | n/a | in scope |
| `oxi_hmac_sha256`, `oxi_hmac_sha384`, `oxi_hmac_sha512`, `oxi_hmac_sha3_224`, `oxi_hmac_sha3_256`, `oxi_hmac_sha3_384`, `oxi_hmac_sha3_512` | Y | Y | n/a | N | N | Y | N | N | n/a | in scope |
| `Module::sha256`, `Module::sha384` | n/a | n/a | n/a | n/a | n/a | N | n/a | n/a | n/a | in scope |
| New: `finalize_into` on the hash types other than `Sha1` | n/a | Y | Y | Y | Y | Y | n/a | n/a | n/a | consistent |
| New, hidden: `finalize_into_with` and `finalize_in_place` on every hash type | n/a | n/a | Y | Y | Y | Y | n/a | n/a | n/a | consistent |
| New, test-only: `preset_message_len` on the seven SHA-1 and SHA-2 types, compiled only under `cfg(test)` or `fault-injection`; `Hmac::preset_message_len`, only under `fault-injection`; and, under the same conditions, the four other kinds of test-only entry point of Interfaces (a fault at a named checkpoint, the call counts, the read of an object's state in place, the count of zeroize calls) | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | consistent |
| New: `sha224_into`, `sha256_into`, `sha384_into`, `sha512_into`, `sha512_224_into`, `sha512_256_into`, `sha3_224_into`, `sha3_256_into`, `sha3_384_into`, `sha3_512_into` | Y | Y | n/a | Y | Y | Y | n/a | n/a | n/a | consistent |
| New: `Shake128::into_reader`, `Shake256::into_reader`, `Shake128Reader::squeeze`, `Shake256Reader::squeeze`, `shake128_into`, `shake256_into` | Y | Y | Y | n/a | Y | Y | n/a | n/a | n/a | consistent |
| New: `Hmac::set_key`, `Hmac::finalize_into` | Y | Y | Y | Y | Y | Y | n/a | n/a | n/a | consistent |
| New, hidden: `Hmac::finalize_into_with`, `Hmac::finalize_in_place`, `BlockHash::block_finalize_into`, `BlockHash::block_finalize_in_place` | n/a | n/a | Y | Y | Y | Y | n/a | n/a | n/a | consistent |
| New, hidden, with no module state read: `initial_state` on the eleven hash types, `Hmac::empty`, `BlockHash::block_empty` | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | consistent |
| New, hidden, with no module state read: `refusal` and `refuse_in_place` on the eleven hash types, which read and set the refused state of an object, the second zeroizing it where it lies; `Sponge::is_refused` | n/a | n/a | Y | n/a | Y | n/a | n/a | n/a | n/a | consistent |
| New, hidden: `sha256::vector_self_test`, the SHA-256 self-test over a given message and digest, for the test that fails the module with a changed vector | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | Y | consistent |
| New, test-only, in the `seam` module of `oxicrypt-sha`, compiled only under `cfg(test)` or `fault-injection`: `all_calls`, `runs`, `admissions`, `count_wipe`, `wipes`, `fail_module_at`, `reach`; and, under the same conditions, `Hmac::hashers`, `Hmac::phase` and the served-call counter `served` of each module of the two accelerated crates | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | consistent |
| New: `oxi_shake128`, `oxi_shake256` | Y | Y | n/a | Y | Y | Y | Y | Y | n/a | consistent |
| `sha256_compress_available` (`oxicrypt-sha-accel`), with its private `available` and `probe` | n/a | n/a | n/a | Y | n/a | n/a | n/a | n/a | n/a | replaced by `sha_ni::available` |
| `sha256_compress` (`oxicrypt-sha-accel`), with its private `compress` and `compress_sha_ni` | n/a | n/a | n/a | n/a | N | Y | n/a | n/a | N | in scope |
| The private helpers of `oxicrypt-sha-accel`: `lanes`, `msg_lanes`, `k_lanes`, `rounds4`, `schedule` | n/a | n/a | n/a | n/a | N | n/a | n/a | n/a | n/a | in scope |
| `keccak_f1600_x4_available` (`oxicrypt-keccak-accel`), with its private `available` and `probe` | n/a | n/a | n/a | N | n/a | n/a | n/a | n/a | n/a | in scope |
| `keccak_f1600_x4` (`oxicrypt-keccak-accel`), with its private `permute_x4`, `permute_x4_avx2` and `round` | n/a | n/a | n/a | n/a | N | Y | n/a | n/a | N | in scope |
| The private helpers of `oxicrypt-keccak-accel`: `pack_lane`, `rotl`, `rotl0`, `rho_pi`, `xor5`, `unsafe_zero` | n/a | n/a | n/a | n/a | N | n/a | n/a | n/a | n/a | in scope |
| Dispatch site `sha256::compress256` (`oxicrypt-sha`) | n/a | n/a | n/a | n/a | Y | Y | n/a | n/a | N | in scope |
| Dispatch site `Sponge4::permute4` (`oxicrypt-sha`) | n/a | n/a | n/a | n/a | Y | Y | n/a | n/a | N | in scope |
| New: `oxicrypt_sha::IMPLEMENTATIONS` | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | Y | consistent |
| New: the modules `oxicrypt_sha_accel::sha_ni` and `oxicrypt_keccak_accel::avx2`, each with `available`, `tested`, its serving function and `self_test` | n/a | n/a | n/a | Y | Y | Y | n/a | n/a | Y | consistent |
| New: the self-test entries of "Acceleration: self-tests", one per implementation | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | Y | consistent |
| New: `oxi_sha224_new`, `oxi_sha256_new`, `oxi_sha384_new`, `oxi_sha512_new`, `oxi_sha512_224_new`, `oxi_sha512_256_new`, `oxi_sha3_224_new`, `oxi_sha3_256_new`, `oxi_sha3_384_new`, `oxi_sha3_512_new`, `oxi_hash_update`, `oxi_hash_finalize`, `oxi_hash_free` | Y | Y | Y | Y | Y | Y | Y | Y | n/a | consistent |
| New: `oxi_hmac_sha256_new`, `oxi_hmac_sha384_new`, `oxi_hmac_sha512_new`, `oxi_hmac_sha3_224_new`, `oxi_hmac_sha3_256_new`, `oxi_hmac_sha3_384_new`, `oxi_hmac_sha3_512_new`, `oxi_hmac_update`, `oxi_hmac_finalize`, `oxi_hmac_free` | Y | Y | Y | Y | Y | Y | Y | Y | n/a | consistent |
| New: `Hmac::verify` | n/a | Y | Y | Y | Y | n/a | n/a | n/a | n/a | consistent |
| New, hidden: `Hmac::verify_in_place` | n/a | Y | Y | Y | Y | n/a | n/a | n/a | n/a | consistent |
| New: `oxi_hmac_sha256_verify`, `oxi_hmac_sha384_verify`, `oxi_hmac_sha512_verify`, `oxi_hmac_sha3_224_verify`, `oxi_hmac_sha3_256_verify`, `oxi_hmac_sha3_384_verify`, `oxi_hmac_sha3_512_verify`, `oxi_hmac_verify` | Y | Y | Y | Y | Y | n/a | Y | Y | n/a | consistent |
| New in the `oxicrypt` crate: `Module::hmac_sha256_verify` and its six siblings, `Hmac::verify` | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | consistent |
| New: `oxi_shake128_new`, `oxi_shake256_new`, `oxi_shake_update`, `oxi_shake_squeeze`, `oxi_shake_free` | Y | Y | Y | Y | Y | Y | Y | Y | n/a | consistent |
| New in the `oxicrypt` crate: `Module::sha224`, `Module::sha512`, `Module::sha512_224`, `Module::sha512_256`, `Module::sha3_224`, `Module::sha3_256`, `Module::sha3_384`, `Module::sha3_512`, the ten into twins `Module::sha224_into` to `Module::sha3_512_into`, `Module::hmac_sha256` and its six siblings, `Module::shake128`, `Module::shake256`, `Module::hash`, `Module::hmac`, `Module::shake`, and the methods of `Hash`, `Hmac` and `Shake` | n/a | n/a | Y | n/a | n/a | Y | n/a | n/a | n/a | consistent |

In the rows of the accelerated crates, Wiped is N because the working values are not zeroized today, and CAST is N because no self-test runs the function itself and nothing ties its use to a self-test that passed; the four crate-level functions are replaced by the modules of the "New" row. In the dispatch-site rows CAST is N because a build with the acceleration feature on runs only one implementation of the compression in the SHA-256, SHA-224 and HMAC-SHA-256 CASTs on a capable processor, and no SHA-3 or SHAKE CAST reaches the four-way permutation. Bounds is N for the AVX2 probe because it does not check the operating system's register state.

## Memory safety and verification

| Check | Target | What it shows | Disposition |
|---|---|---|---|
| `SAFETY` comments | `crates/oxicrypt-ffi/src/hash.rs` and the helpers it calls (`aes::span`, `aes::disjoint`, `aes::input`, `rbg::write_out`, `rbg::wipe_and_free`, `zero_out`). The 24 uncommented `unsafe { slice_from_raw(..) }` blocks of the 17 functions in `lib.rs` are replaced by calls of those helpers. | Every unsafe block of the family states why its contract holds; `clippy::undocumented_unsafe_blocks` reports none in `hash.rs`; `scripts/check-unsafe-safety-comments.sh` watches `hash.rs`, and the accelerated crates as `prd/module.md` states. In `oxicrypt-sha-accel` and `oxicrypt-keccak-accel` every `unsafe` block is a call of a `target_feature` function, made in `self_test` after the probe or in a serving function in the state tested, and its comment says which; `oxicrypt-keccak-accel` gains the `XGETBV` block; zeroizing adds no `unsafe` block to either crate, since the vector-typed functions are in `oxicrypt-zeroize`. The 24 blocks were the script's positive control. Its new control is `scripts/fixtures/undocumented-unsafe.rs`, a file compiled into no crate that holds one unsafe block with no comment: the script scans the fixture first and fails unless it reports exactly that block. | in scope |
| Kani | `hash_span_checks_admit_only_valid_disjoint_ranges` (the pointer checks of the one-shot and handle functions); `hash_header_refuses_every_other_header` (the header check); `sha2_counter_refuses_exactly_past_bound` (`oxicrypt-sha`); `sha2_padding_stays_in_buffer` (`oxicrypt-sha`); `sponge_offsets_stay_in_rate` (`oxicrypt-sha`); all listed in `scripts/check-kani-proofs.sh` | The first: for every pointer address and length of the word size, the checks return `Ok` only when every range is non-NULL where required, at most `isize::MAX` long, inside the address space and disjoint from every output and handle. The second: for every 8-byte header value outside the handle type's set of kinds (ten for `OxiHash`, seven for `OxiHmac`, two for `OxiShake`, each with the type's magic), the handle is refused. The third: for every `u64` counter and every `usize` addition, the checked addition refuses exactly when the sum passes the bound. The fourth: for every buffered length from 0 to one byte below the block size, for the 64-byte and the 128-byte block, padding writes inside the buffer and yields one or two blocks. The fifth: for every position below the rate, at the rates 72, 104, 136, 144 and 168, with the permutation replaced by a stub, one step of an absorb and one run of a squeeze index inside the state and leave the position below the rate; a call of any length repeats that step or run. The proofs show these results and the absence of a panic on these paths. They show nothing about timing. `scripts/check-kani-proofs.sh` exits 0 with the five harnesses verified. Run as trial proofs on the parent commit, `sha2_padding_stays_in_buffer` and `sponge_offsets_stay_in_rate` reached a verdict in 834 and 140 seconds, each with an assertion that fails there. No CI job runs Kani. Kani does not model the processor instructions of the accelerated crates, so no proof covers an accelerated function; their check is the oracle tests, which compare each with the portable implementation state for state. | in scope |
| Fuzzing | `crates/oxicrypt-ffi/fuzz/fuzz_targets/hash_handles.rs`, run by `crates/oxicrypt-ffi/fuzz/run-hash-handles.sh`, over all 47 exported functions and the eight verification functions | No crash and no out-of-bounds access under the sanitizer build; the code returned by each call is the first failing check of this document; a canary shows the output buffer unwritten on every failure; a message split across updates yields the digest, MAC or output of the one-shot function; no call succeeds on a finalized handle. `--coverage` fails when a function of the family that the header declares was never entered. | in scope |
| Miri | The unit tests of `oxicrypt-sha`, `oxicrypt-hmac` and `oxicrypt-xof`, and `hash::tests::` in `oxicrypt-ffi`, added to the selection of the CI job `miri` | No undefined behaviour on the paths the tests run: handle construction, the header read, in-place keying and finalizing, staging, free. Miri cannot run the tests that start a child process (the fork test of the hold word, and the error-state tests that need one process per fault), the tests that read vector files, and the tests that draw from the entropy source. Those run in the ordinary test jobs. The tests that call a probe or an accelerated function, and the implementation self-test entries, are left out of the Miri selection, as `prd/module.md` states; the CI jobs it requires run them on a processor that has the instructions. | in scope |

## Comments

Every source file this change touches meets the **Comments** rules of `AGENTS.md` when the change lands, over the whole file and not only its changed lines. A comment that is none of the kinds those rules list is removed. A comment that claims a property is backed by a test that fails without it, says that the property is unproven, or is removed.

## Security Policy

The Security Policy is held outside this repository. Its edits are one pull request there for the family, and it merges together with the change it describes. `tools/doc-guard` gains an assertion for each statement below, added to its guarded list.

- **HMAC key statement (FIPS 198-1 §6).** After construction the key exists only in the inner and outer hash states. The statement now also says that the compression function keeps no copy of a block, schedule or working variable after it returns, which is what makes the first sentence hold, and states the limit on compiler-made copies in the words of Interfaces.
- **Integrity test temporaries (ISO/IEC 19790 §7.5 [05.10]).** The paragraph states that the hash code the test runs zeroizes its intermediates and that the fingerprint is computed into zeroized storage, with the same limit.
- **Sponge and hash state coverage.** The statement on what `Drop` covers names the permutation scratch as zeroized per call. It covers the portable and the accelerated implementations alike.
- **Acceleration.** `prd/module.md` lists the statements on the setting, the accelerators claimed, the implementations per algorithm, the testing of both executions, the self-tests per implementation, the validated configuration and register contents. This family supplies the rows of the implementation table that "Acceleration: implementations, probes and dispatch" names, and the SHA extensions as the accelerator its compression uses. The self-test list gains one entry per implementation, as "Acceleration: self-tests" describes them. The policy says that in the validated configuration no service reaches the four-way permutation.
- **Service rows.** SHA-1 has no standalone digest row; it appears only inside HMAC-SHA-1, KBKDF and PBKDF2. Each digest row names its Rust functions, the into forms included, and its C functions, the handle functions included. Each HMAC row does the same and names the 14-byte key minimum. Two rows are added for SHAKE128 and SHAKE256 with their Rust and C functions and the unrestricted profile. The C rows state that streaming is provided for SHA-2, SHA-3, HMAC and SHAKE.
- **SSP table.** The HMAC key row states the 14-byte minimum, the 65,536-byte maximum, and that the keyed state is a CSP zeroized on drop or free and never duplicated. The streaming-state row covers the hash, HMAC and SHAKE objects and handles and their zeroization on finalize, drop and free.
- **Self-test rows (SP 800-140B Rev. 1 §10).** 24 rows: for each, the function, the message length, for HMAC the 14-byte key, for SHAKE the output length, and full-length comparison. The rows state the order rule and its one exception, the integrity group, and name the source of each vector: a NIST-issued case, or the independent generator and its NIST-issued anchor.
- **HMAC usage rules.** Keys under 112 bits are refused for every call of the HMAC service; the hidden constructor that other services of the module build on applies each service's own key rule. There is no legacy verification service (IG C.M). The 14-byte check enforces a key's length, not its strength: the operator provides a key whose security strength meets or exceeds that required to protect the data, keeps it secret, and generates it as SP 800-133 specifies (IG C.L Resolution C.1 to C.3). An HMAC key is not used for another purpose (FIPS 198-1 Announcement, item 8). A key longer than the block size is reduced to the digest length before use (FIPS 198-1 §3). The module returns full-length MACs; no truncated HMAC is validated, so a caller that truncates does so outside the module's services, keeps the leftmost bits and at least 32 (IG C.D Additional Comments 2 and 4, IG C.L); the operator bounds failed verifications as IG C.L Resolution C.5 requires. HMAC-SHA-1 is approved at full length.
- **HMAC verification.** Each HMAC service row names its verify functions. The module verifies a MAC of the full length only, computes it with the code that generates one, compares the two with the comparison of `prd/module.md`, never outputs the computed MAC, and reads the module state before it returns either answer. It counts no failed verifications. A caller that receives a truncated MAC computes the MAC, truncates it and compares with `secret_eq`.
- **Tested domains (IG C.B, IG C.C Resolution 2a).** Each key length a service accepts lies in the capability registered for algorithm testing. Message lengths are tested from 0 to 8,192 bytes and at 1, 2, 4 and 8 GiB, and are accepted at every length up to the length bounds. SHAKE outputs are tested from 2 to 8,192 bytes, and are accepted at zero and one byte and above 8,192 bytes. The statement names both differences.
- **State checks (ISO/IEC 19790 [10.09]).** Every constructor, update, finalize and squeeze call on a hash, HMAC or SHAKE object or handle, the `finalize` of a SHAKE object included, reads the module state before it computes, and every call that writes output reads it again after its last computation. A `_free` function works in every state.
- **SHA-1 usage rule (IG 2.4.A, IG 2.4.C, SP 800-131A Rev. 2 §9).** The standalone digest is not a service of the module, approved or non-approved.
- **SHAKE usage rules (IG C.C, IG C.K, FIPS 202 §7 and Appendix A.2).** SHAKE128 and SHAKE256 are standalone services; they are not hash functions and are not used inside HMAC, a DRBG or a key derivation function; outputs of different lengths over one message are prefixes of one another; a short output gives less security strength than the function's name states (FIPS 202 Appendix A.1); output is in whole bytes.
- **Length rules.** Messages are whole bytes; the length bounds of Numbers; a message past its length bound yields no digest.
- **Indicator (IG 2.4.C).** The success return of a one-shot function, or of the finalize or squeeze call of a streaming object or handle. The success of a constructor or an update acknowledges that call only. A refusal returns an error and leaves no output.
- **Outside the service interface.** `Sponge`, `Sponge4`, the hidden constructors and the proof-token forms are not services. The service that calls them is responsible for the state checks.
- **C interface accounting.** The export count rises by 30.
- **IG sections.** C.D (2020-09-21) is read whole against this family, and the repository's `ISA.md` lists it among the sections reconciled at their current date. For six other sections the Security Policy states only the resolutions this family reads and meets, as the Standards table quotes them, and claims no reconciliation of the whole section: 2.4.A Resolution (2026-08-19), 10.3.B Resolution (2026-08-19), C.C Resolutions 1 and 2a (2026-02-27), C.K Additional Comment 7 (2025-09-02), C.L Resolutions C.1 to C.3 and C.5 (2023-07-25) and C.M Resolution 2 (2024-12-20). The repository's `ISA.md` lists those six in its cited list with these dates. 10.3.A (2026-11-20), 2.4.C (2023-11-22) and C.B (2020-09-21) are already in its reconciled list. 10.2.A (2023-03-17) stays in the cited list: only its Resolution 2 rule on test data is applied here.

## This revision

Everything below is measured against release 0.28.0. `OXI_ABI_VERSION` stays 4. No C function is removed and no parameter, return type or output size changes.

**HMAC verification is an addition.** `Hmac::verify`, the hidden `Hmac::verify_in_place` and the type `MacError` in `oxicrypt-hmac`; the eight C functions of "C functions: HMAC verification", with eight lines appended to `crates/oxicrypt-ffi/abi/v4.txt`; and `Module::hmac_sha256_verify` with its six siblings and `Hmac::verify` in the `oxicrypt` crate. `oxicrypt-hmac` calls `oxicrypt_module::ct_eq`. The documented meaning of `TagMismatch = 22` names an HMAC that does not verify. Nothing breaks for a caller.

**Breaking for Rust callers of the algorithm crates, except the fifth, which is a fix:**

- `sha1` and `Sha1::new` return `Error::AlgorithmRestricted` in every profile, `Sha1::finalize` is removed, and `oxicrypt_module`'s unrestricted profile no longer admits `Service::Sha1`.
- `Hmac::new`, and so `HmacSha1::new` to `HmacSha3_512::new`, return `Error::InvalidInput` for a key under 14 bytes or over 65,536 bytes.
- `Hmac::finalize` and `Hmac::finalize_with` are removed; `finalize_into` and `finalize_into_with` consume the object. `Hmac` has no `blank` state. `BlockHash` is sealed, loses `Clone` and `block_finalize`, and gains `block_empty`, `block_finalize_into` and `block_finalize_in_place`. The trait method `prf_finalize` of `oxicrypt-kdf` becomes an into form.
- `Sponge::squeeze` returns `Result<(), Error>`. No other signature of the sponge, the SHAKE types or the SP 800-185 types changes.
- A SHAKE or sponge call out of order is checked in every build, and a debug build no longer panics there. This is a fix: in releases through 0.28.0 a release build made no such check, so a `squeeze` before `finalize`, or an `update` after it, on `Shake128`, `Shake256`, `Sponge` or `Sponge4` returned bytes that are not the function's output and reported success. The changelog states it as a fix. A form that returns `Result` returns `Error::InvalidInput`, a second `finalize_into` on an SP 800-185 type included. `squeeze_with`, `Sponge4::squeeze_4` (also for inputs or outputs of unequal length) and the fourteen hidden SP 800-185 forms fill their output with zeros and put the module in its error state.
- `update` on every hash, HMAC and SHAKE object, `finalize` on a SHAKE object, `Sponge::absorb` and `Sponge4::absorb_4` read the module state. Outside `SelfTest` and `Operational` they absorb nothing and leave the object zeroized and refused.
- The output methods check the module state at entry and again after the computation. `Hmac::finalize_into`, `squeeze` on a SHAKE type or reader and the `_into` SHAKE functions zeroize what they wrote when the second check refuses.
- `Sha3<RATE, OUT>`, `Sponge<RATE>` and `Sponge4<RATE>` compile only for the parameters named in Interfaces.
- A SHA-1 or SHA-2 message past the length bound returns `Error::InvalidInput` from finalize; through the by-value `finalize_with` it puts the module in its error state.
- `finalize` on a hash type and `squeeze` on a SHAKE type can return `Error::NotOperational` from the release check after the computation, as well as from the check at entry.

**Breaking for C callers:**

- The seven `oxi_hmac_sha*` one-shot functions return `InvalidInput = 5` for a key under 14 bytes or over 65,536 bytes.
- The 17 one-shot functions return `InvalidInput = 5`, where they returned `NullPointer = 10`, for a NULL data pointer with a non-zero length, and report any `10` before any `5`. The seven HMAC functions return `NullPointer = 10` for a NULL key pointer whatever `key_len`.
- The SHA-224, SHA-256 and HMAC-SHA-256 one-shot functions return `InvalidInput = 5` for a message past the length bound.
- The 17 one-shot functions return `InvalidInput = 5` for an output that shares a byte with an input, and for a range that passes the end of the address space.

**Not breaking:** every addition of Interfaces; the by-value forms other than `Sha1::finalize`, which keep their signatures; the crates `oxicrypt-ml-kem`, `oxicrypt-slh-dsa`, `oxicrypt-lms`, `oxicrypt-xmss`, `oxicrypt-eddsa`, `oxicrypt-ecdsa`, `oxicrypt-rsa` and `oxicrypt-entropy`, of which no file is edited. A caller who changes nothing runs the portable hash code, as a default build does today.

**Breaking for builds that set an acceleration feature:**

- The feature removal of "Acceleration: build"; `prd/module.md` states what a build that named a removed feature does instead.
- `accel-keccak` of `oxicrypt-ml-dsa` no longer turns on anything in `oxicrypt-sha`. A build that sets it still compiles the batched matrix expansion, which now runs the AVX2 permutation only after the module is initialized with the setting on, and the portable four-way permutation otherwise.
- The crate-level functions of `oxicrypt-sha-accel` and `oxicrypt-keccak-accel` are replaced by the modules `sha_ni` and `avx2`, whose serving functions return `false` until the module's self-test has passed in the process.
- The AVX2 probe returns `false` on a processor whose operating system has not enabled the AVX register state. This is a fix to releases through 0.28.0 and affects only builds that set `accel-keccak`: such a build ran AVX2 instructions there.
- `oxicrypt-sha-accel` and `oxicrypt-keccak-accel` depend on `oxicrypt-zeroize`.

**Breaking for users of the `oxi` tool:** `oxi hash sha1` prints no digest. It prints the module's refusal on standard error and exits with code 1. `oxi hmac sha1` is unchanged.

**Not in any shipped build:** the `fault-injection` feature of `oxicrypt-sha` and `oxicrypt-hmac` and `preset_message_len` and the other test-only entry points of Interfaces. A default build and the validated build have none of them.

**Tracked work this change delivers:**

- Issue 314: `Hmac::finalize_into` and `Hmac::finalize_into_with`, the DRBG's `HmacAlg::mac` implementations over the latter, the block and schedule locals of every hash core (SHA-224 has its own code; SHA-384, SHA-512 and SHA-512/t share one core), the source scan extended to `oxicrypt-sha`, and the manifest entry for `finalize_into`.
- Issue 242, for the files this change touches: the comment review of the Comments section.
- Issues 189 and 190, for this family: the manifest entries and error variants named under Documentation and inventories.
- Issue 283, for this family: the `coverage-baseline` lines named there.
- Issue 301, for this family: the examples that call `oxi_sha256` check its return code against the header contract.
- The HMAC power-up self-tests use keys of an approved length.
- The C header contract lists every return code of the 17 functions, with its `tools/doc-guard` test.
- The SHA-256 "abc" test names its source.
- The deferral of the HMAC key minimum and of the by-value PRF output recorded in `prd/key-derivation-approved-services.md`, to which `prd/tls-kdf.md` refers, is taken up here.

Issue 315 (the guard of the hidden constructors) and issue 200 (the export count's home) are not delivered here; the export count this change produces is stated above.

## Rulings

Bullets marked "rule 2" are design calls this document makes where the standards and the earlier rulings leave a choice: the option a reviewer would judge strongest is taken. The others record rulings already made.

- `CShake128::new`, `Kmac128::new`, `TupleHash128::new`, `ParallelHash128::new`, `self_test_cshake128` and every other SP 800-185 function of `crates/oxicrypt-xof/src/lib.rs`: out of scope, because they get their own PRD. No post-quantum algorithm of the module calls them, and the KMAC key rules are settled there. No signature of theirs changes here; their bodies change only as the sponge's phase checks require.
- `oxicrypt-sha-accel` and `oxicrypt-keccak-accel`: reviewed here and compiled into the module, by the rulings recorded in `prd/module.md` on accelerated implementations, the setting, threads, the validated configuration and later implementations.
- Self-test vectors of the implementation entries (rule 2): the SHA-256 CAST message recorded as padded blocks, and four SHAKE128 cases of one length run at once through `Sponge4`, so that each entry is a known answer of a FIPS 180-4 or FIPS 202 function computed on the implementation under test.
- `oxicrypt-ml-dsa`: the post-quantum crates are not edited by this work, so ML-DSA does not use the four-way permutation in the validated configuration until its own review. Its `accel-keccak` feature becomes a feature of that crate alone and is off in the validated configuration. Rejected: a run-time choice inside `oxicrypt-ml-dsa`, which would edit its source and make selectable an expansion that no ML-DSA self-test runs.
- Names of the accelerated modules (rule 2): `sha_ni` and `avx2`, with the list names `sha-ni` and `keccak-avx2`.
- Hidden constructors (`new_internal`, `new_with`) and issue 315: they keep `require_self_test_started`. The guard of the hidden constructors that exist today is decided module-wide, not per family.
- Zeroization: block copies are removed where possible and zeroized where one remains; the schedule is a local zeroized at the end of each compression; the working variables are held in arrays zeroized with it; one document covers every hash core; the acceptance is a source check in `tools/doc-guard`; benchmarks are recorded before and after with no ceiling.
- HMAC verification: inside the module. A verify function computes the MAC and compares it, so the computed MAC never reaches the caller and no caller writes the comparison. Rejected: leaving the comparison to the caller with a sentence of advice.
- Verified length (rule 2): the full MAC and no other. A truncated HMAC is not a service of the module (IG C.D Additional Comment 2), so the Rust functions take an array of `L` bytes and `oxi_hmac_verify` refuses another length with `InvalidInput = 5`.
- Result of a mismatch (rule 2): its own value, `MacError::Mismatch` in Rust and the existing `TagMismatch = 22` in C, returned only after the release check. Rejected: a new variant of `oxicrypt_module::Error`, which carries refusals; a `bool`, which a caller can drop without reading.
- `verify_in_place` (rule 2): a hidden form that takes the state token itself and makes the release check itself, so that the answer a C caller receives was checked inside the boundary. Rejected: a proof-token form whose release check would fall to `oxicrypt-ffi`.
- A CAST for verification (rule 2): none of its own. Verification runs the generation code, which each of the eleven HMAC CASTs runs, and the comparison, which is not a cryptographic algorithm. Open risk R10 holds the alternative.
- C verification functions (rule 2): one beside each one-shot HMAC function and one for the handle, so that every C caller of the family can verify without writing a comparison.
- `Hmac::verify` of the `oxicrypt` crate (rule 2): it takes a slice, because the MAC length of its handle is known only at run time, and refuses a slice of another length with `Error::InvalidInput`. The module's own `Hmac::verify` takes an array.
- A verified handle is spent (rule 2): `oxi_hmac_verify` finalizes the handle whatever the answer, as `Hmac::verify` consumes the object. Rejected: a handle that stays live after a mismatch, which would let one keyed state be tried against many MACs.
- Legacy HMAC verification: none. The 14-byte minimum applies to every call of the HMAC service. A legacy service would rest on IG C.M and need testing of its own.
- HMAC self-tests: eleven, with 14-byte keys and full-length comparison, and messages of at least 28 bytes.
- HMAC self-test vectors: the expected MACs come from an independent generator that shares no code with the module, writes nothing until it reproduces a NIST-issued case for the same variant, has a `--check` mode, and names its anchor per variant in the vector manifest. The same source rule applies to a hash or SHAKE CAST for which no published vector of the required shape exists.
- Short HMAC key: `Error::InvalidInput`, C code 5, as the SP 800-108 functions already return for a short key.
- MAC length: full length only. Truncation is the caller's, to at least 32 bits. HMAC-SHA-1 stays at full length.
- Result codes: no code is added for an argument condition, here or module-wide.
- Breaking signatures: allowed in `oxicrypt-hmac` and the SHAKE types, so that misuse is impossible by type where callers allow and an error elsewhere, never a panic and never a debug-only check.
- Callers outside the three crates: only the families already reviewed (the DRBGs, key derivation, the TLS key derivation) move to the into forms now. Ed25519, ECDSA, RSA and the post-quantum crates move in their own reviews, each listed in `ROADMAP.md`.
- Standalone SHA-1: not an approved service. A policy rule on collision resistance was rejected, because it is a condition the module cannot see.
- New C functions: SHAKE128, SHAKE256 and streaming handles for hash, HMAC and SHAKE are added now, on the handle contract of `prd/drbg.md` and `prd/aes.md`. Nothing is added on SHA-1.
- Self-test coverage: a CAST for every function and every pairing, compared at full length. SHAKE is a standalone service with a policy rule on its approved uses. No truncated digest is offered. Lengths are whole bytes. A message past the length bound fails closed. Keyed states are CSPs, zeroized on drop and never cloned out. Any key at or above the minimum is accepted. The operator bounds failed verifications.
- Release check (rule 2): every public function that writes output checks the module state at entry and also after its last computation, zeroizing what it wrote on a refusal. The one-shot functions and the forms added here use `require_operational_for_output` for the second check; the existing by-value `finalize` and the public SHAKE `squeeze` use `require_self_test_started`, because the CASTs of other crates call them during self-test.
- State read in the absorbing calls: `update` and `absorb` on every object, and `finalize` on a SHAKE object, read the module state and, outside `SelfTest` and `Operational`, zeroize the object and mark it refused, the output call reporting it. This is how ISO/IEC 19790 [10.09] is met for a multi-call object, as the AES and DRBG handles meet it. Rejected: leaving `update` unchecked and resting on the entry and release checks of the output call, under which an object would go on compressing after the module entered its error state. The cost, one atomic load per call inside the measured loops, is Open risk R5.
- Proof-token forms (rule 2): the output forms among them read no module state; the enclosing service is responsible for the release check, and a `tools/doc-guard` test lists every caller with the check that follows it.
- Length bound (rule 2): `update` keeps its signature and marks the object refused; the refusal is returned by finalize, the single write point. The by-value `finalize_with`, which cannot return an error and whose callers are not edited here, enters the module's error state. Rejected: a `Result` from `update`, which would edit every caller in every crate.
- SHA-1 mechanism (rule 2): `sha1` and `Sha1::new` are refused through the profile gate in every profile, with `Service::Sha1` kept so the error names it. Rejected: keeping the digest as a non-approved service, which IG 2.4.A does not permit in the approved mode.
- SHAKE and sponge call order: the `&mut self` calls keep their names and mark the object refused, and the refusal arrives at the output call. `Sponge::squeeze` returns `Result`, and every form that already returns `Result` propagates `Error::InvalidInput`. The hidden forms that return nothing (`Shake128::squeeze_with`, `Shake256::squeeze_with`, `Sponge4::squeeze_4` and the fourteen hidden SP 800-185 forms) keep their signatures and, on a violation, zeroize the state, fill `out` with zeros and enter the module's error state. No file outside the three crates is edited and no SP 800-185 signature changes. Rejected: a `Result` from every form, which would change four files and nineteen functions of the post-quantum crates before their own reviews. The error state on these forms lasts only as long as the forms do: the review of each post-quantum family moves its callers to a squeeze that returns `Result`, and `ROADMAP.md` lists the removal of `squeeze_with` and `squeeze_4` after the last of them. `into_reader` gives the form in which misuse does not compile. Also rejected: changing `finalize(&mut self)` to consume the object, for the same reason.
- HMAC shape (rule 2): the public finalize consumes; `finalize` and `finalize_with` are removed, not deprecated; the hidden `empty`, `set_key` and `finalize_in_place` build, key and finalize a keyed state in one place, the shape of the AES key types, so that `Drop` covers every path; `BlockHash` is sealed. Rejected: a constructor into uninitialised storage, which leaves a keyed state that no destructor wipes. The hash and SHAKE types keep `Clone`; `Hmac` has none.
- By-value forms (rule 2): the one-shot functions gain into twins and keep their by-value forms for public input; `finalize` and `finalize_with` are removed once the deferred crates have moved.
- `oxicrypt-integrity`: its one digest site, `key_fingerprint`, moves to the into form now, as an exception to the list of families that move, because ISO/IEC 19790 [05.10], quoted in Standards, is a "shall" for the temporaries of the integrity test.
- `oxicrypt-entropy`: it does not move in this change. The clause that covers its conditioned-seed digest (`pipeline.rs:234`) is a "should", and `prd/drbg.md` names that crate a family of its own; `ROADMAP.md` carries the line.
- SHA-1 object (rule 2): `Sha1` loses its non-token `finalize` and gains no `finalize_into`, so that a `Sha1` from the hidden constructor cannot be turned into a digest through a public call.
- HMAC CAST message length (rule 2): 28 bytes, by the rule IG 10.2.A Resolution 2 writes for the integrity test.
- Hash CAST feeding (rule 2): two updates split inside a block, so the buffered path crosses a block boundary.
- `oxicrypt` digest twins (rule 2): each `Module` digest function has an into twin, because the C function beneath already writes into caller storage.
- Handle shape (rule 2): three general handle types with a header, a constructor per algorithm, a hold word that returns `Busy = 32`, single use, and no SHAKE finalize function, the first squeeze ending the absorb phase. A handle not in use at a fork works in the child; one in use is refused.
- C check order: all 47 functions take the pointer rules and the check order of `prd/drbg.md` and `prd/aes.md` by reference, the constructor's allocation after steps 1 and 2 included; every failure leaves the output unwritten.
- SHAKE lengths (rule 2): a zero-length output is accepted; one C call, and one call of its Rust counterpart, returns at most 65,536 bytes.
- CAST vectors and order (rule 2): every hash and SHAKE message crosses a block boundary, every SHAKE output crosses the rate, each hash CAST precedes its users in the algorithm list with the integrity group as the one exception, and the long-key branch of HMAC is left to unit tests and ACVP.
- Type parameters (rule 2): `Sha3`, `Sponge` and `Sponge4` reject other parameters at compile time.
- `initial_state` (rule 2): a hidden constructor on the eleven hash types that reads no module state and has no guard, because `Hmac::empty` returns `Self`, not `Result`, and is built in the allocation before `set_key` makes the profile and key checks; the object's first `update` or `set_key` makes the state check.
- Reason of a refusal (rule 2): a refused object reports `Error::NotOperational` when a state read refused it and `Error::InvalidInput` otherwise, through the proof-token forms that return `Result` as through the public ones. The `current` field of that `Error::NotOperational` holds the state the refusing read found, which the object records, not the state at the time of the output call. The hidden forms that return nothing report no reason: they return zeros and put the module in its error state.
- Callers during the self-tests (rule 2): the DRBG and integrity sites and the hash and HMAC CASTs of this family use the proof-token forms with a token taken at the site's entry, because the public into forms release output only on an operational module. The SHAKE CASTs use `new_internal` and the public `squeeze` and take no token.
- `oxi hash sha1` (rule 2): the subcommand keeps the name and reports the module's refusal with exit code 1, the way the tool reports every refusal of the module, so that the tool offers no standalone SHA-1 digest and a script sees the module's own answer and not an unknown name.
- Length-bound seam (rule 2): `preset_message_len` behind `fault-injection`, the feature the other families use for test-only entry points, forwarded through `oxicrypt-hmac` and `oxicrypt-ffi`; the validated build fails `validated_build_matches_its_definition` when the feature is on.
- Rust counterparts (rule 2): kind enums and owning types, as `DrbgKind` and `Drbg`; digests by value as `Module::sha256` returns them; MACs and XOF output into caller storage.
- `SAFETY` comment control (rule 2): a fixture file replaces the 24 blocks as the script's positive control.

## Open risks

| # | Risk | Probe that settles it |
|---|---|---|
| R1 | Some services make no state check after their last call of a proof-token form: ML-DSA signing and ML-KEM decapsulation return without a release check, and `oxicrypt-entropy` makes none. After a hidden form has entered the error state, or after the module has failed for another reason, such a service runs on to its return. The remedy belongs to the module-wide guard work of issue 315. | The `tools/doc-guard` test `token_form_callers_are_listed`: its first run lists every such caller and the check that follows it, and the services found without one are recorded against issue 315. |
| R3 | The compiler may copy schedule or working-variable words to stack slots outside the zeroized aggregate. Source code cannot prevent it. | Disassemble the release build of each compression function, of `keccak_f1600` and of every function of this family's accelerated crates that carries a `target_feature` attribute, on x86-64 and AArch64 Linux, list in the run record every stack slot written, and record which lie outside the aggregate; the listing says that the other targets are not read. A slot found outside it is named in the Security Policy's sentence on the limit; any further change is decided by the project lead. |
| R4 | The cost of zeroizing per compression is unmeasured. | Run the benchmark cases of Interfaces on the tree before the change and record them, so that the after figures have a baseline. |
| R5 | The timed region of the jitter source (`crates/oxicrypt-entropy/src/jitter.rs:369-372`) calls a hash type, and the post-quantum crates call `update` and the sponge inside the loops their benchmarks measure. Zeroizing inside the compression function and the state read of every absorbing call change those instruction sequences, on which the entropy assessment and the health-test cutoffs were measured. | Collect raw samples of the jitter source before and after and compare the SP 800-90B estimates and the health-test failure rates; run the post-quantum benchmarks before and after. Both pairs of figures go in the benchmark record of Interfaces. |
| R6 | The registered capabilities of the Standards row "Accepted domains and tested domains" are not yet exercised by sessions on the demonstration server: HMAC keys of 112 to 524,288 bits, the full MAC length only, the large-data test for SHA-1, SHA-2 and SHA-3. The ACVP harness holds the registration, and SHA-1 is driven through `Sha1::new_internal`. The server may refuse a registration in this form; the correction is then in the harness and leaves the services as they are. | Run one session for each algorithm of the family on the built code, with the acceleration setting off and on, and record the session numbers in the algorithm evidence. The two domains that go beyond any ACVP test (message lengths between the tested ones, and SHAKE outputs of zero or one byte or of more than 8,192 bytes) stay as accepted, stated in the Security Policy. |
| R8 | The batched matrix expansion of `oxicrypt-ml-dsa` is run by no ML-DSA self-test. This is a gate on the ML-DSA review, not on this change: `accel-keccak` of `oxicrypt-ml-dsa` stays off in the validated configuration until that review has added a self-test of the batched expansion and decided how it is selected. | The line of the validated-configuration definition that holds the feature off, which `validated_build_matches_its_definition` enforces; the `ROADMAP.md` line for the ML-DSA review. |
| R9 | The risks shared with the other families are in `prd/module.md`: the processors and instructions the known list names, AVX2 not among them (its R2), and the cost of the loads at a dispatch site (its R3). Each is a gate for this family's accelerated code as well. | The probes named there. |
| R10 | A laboratory may hold that HMAC verification is a function of its own that the HMAC algorithm certificate does not cover, since ACVP tests generation only. | The question put to the laboratory before submission: verification computes the MAC with the tested generation code and compares. The answer may concern the certificate, the self-tests or both, and a self-test does not settle a question about the certificate. If a verification self-test is asked for, it cannot run `verify` or `verify_in_place`, whose release check admits only an operational module: the computation and the comparison move into one crate-private function that both of them and the self-test call, admitted during the self-tests as the proof-token forms are, and each HMAC CAST also runs it with the right MAC and with one changed byte. No interface a caller sees changes (laboratory question Q4). |

## Out of scope

- The SP 800-185 functions (cSHAKE, KMAC, KMACXOF, TupleHash, ParallelHash and their self-tests): their own PRD, per Rulings.
- The acceleration setting, the list type, the validated configuration, the CI jobs and the testing of both executions: `prd/module.md`. AES and GHASH: `prd/aes.md`.
- A self-test for the batched matrix expansion of `oxicrypt-ml-dsa`, the way it is selected, and any edit to that crate's source: the ML-DSA review, with Open risk R8.
- Accelerated implementations that do not exist yet. A further implementation of the SHA-256 compression or of the four-way permutation arrives by the steps of "Adding an implementation" in `prd/module.md`. An accelerated SHA-1 or SHA-512 compression, a single-state accelerated permutation and an eight-way permutation are new operations or operations that gain their first dispatch site, each designed in the review that adds it.
- Clearing processor registers after an accelerated call: the limit stated in `prd/module.md`.
- Kani and Miri for the accelerated functions: neither models the processor instructions; the oracle tests and the self-tests are their checks.
- The guard of the hidden constructors (issue 315): decided module-wide, per Rulings.
- Moving Ed25519, ECDSA, RSA, ML-KEM, ML-DSA, SLH-DSA, LMS and XMSS to the into forms: each in its own review, per Rulings.
- Moving `oxicrypt-entropy` (`pipeline.rs:234`) to the into forms: that crate is a family of its own, per Rulings; `ROADMAP.md` carries the line.
- A state check after the last proof-token call of every service outside the three crates: issue 315, with Open risk R1.
- A legacy HMAC verification service, truncated HMAC as a service, and verification of a truncated MAC: per Rulings.
- A count of failed verifications inside the module: the operator's, per Rulings.
- Any new public function or service on SHA-1, in Rust or in C; the hidden `initial_state`, `finalize_into_with` and `finalize_in_place` and the test seam of Interfaces are not services.
- A reset or re-key function on a handle, and SHA-224, SHA-512/224, SHA-512/256 or SHA-1 HMAC pairings in C: the C interface keeps the seven pairings it has.
- The remaining callers of `slice_from_raw` in `crates/oxicrypt-ffi/src/lib.rs` outside this family: they belong to the families that own them.
- Bit-oriented messages and outputs.
- Constant-time claims: no proof or test of this document shows one.
