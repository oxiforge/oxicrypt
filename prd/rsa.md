# The module signs and verifies with RSA, and transports keys with RSA-OAEP, at 2048, 3072 and 4096 bits

Status: approved, with its acceptance criteria in `ISA.md`, by the merge of the pull request that adds this file.

This is the specification of the RSA family: the signature schemes RSASSA-PKCS1-v1_5 and RSASSA-PSS, key transport with RSA-OAEP, key generation and import, the big-integer arithmetic under them, and the C and Rust interfaces to them. It is written against the module as `prd/module.md`, `prd/drbg.md` and `prd/hash-and-hmac.md` specify it, and it follows `prd/ecdh-ecdsa.md` wherever the two families meet the same question.

## Terms

- **Modulus `n`.** The product of two primes `p` and `q`. **`nlen`** is its length in bits: 2048, 3072 or 4096. **`k`** is its length in bytes: 256, 384 or 512. A modulus of a size has its top bit set.
- **Public key.** The pair `(n, e)`. **Public exponent `e`.** An odd integer with 2^16 < e < 2^256, which the module takes as a `u64` and so below 2^64.
- **Private key.** The values `p`, `q`, `dP`, `dQ` and `qInv` of the Chinese Remainder Theorem form of RFC 8017 §3.2, with `n`, `e` and the private exponent `d`.
- **Signing key, key-transport key.** A private key whose one purpose is signature generation, or whose one purpose is the decryption of transported keying material. The purpose is fixed when the key is generated or imported.
- **PKCS #1 v1.5 signature.** RSASSA-PKCS1-v1_5 of RFC 8017 §8.2, as FIPS 186-5 §5.4 approves it. **PSS signature.** RSASSA-PSS of RFC 8017 §8.1, as FIPS 186-5 §5.4 approves it, with MGF1 over the hash of the message and a salt as long as that hash's output.
- **Hash.** SHA-256, SHA-384 or SHA-512, as `prd/hash-and-hmac.md` specifies them. **`hLen`** is its output length in bytes: 32, 48 or 64.
- **OAEP.** RSAES-OAEP of RFC 8017 §7.1 with SHA-256 and MGF1 over SHA-256, used as the scheme KTS-OAEP-basic of SP 800-56B Rev. 2. **Keying material.** The byte string an OAEP encryption transports. **Label.** The optional byte string both sides bind into an OAEP ciphertext.
- **Private operation.** The computation `x^d mod n`, carried out through `p` and `q`. **Public operation.** The computation `x^e mod n`.
- **Blinding value.** A random integer `r` by whose power `r^e` the input of a private operation is multiplied, and by whose inverse the result is multiplied, so that the private exponentiation runs on a value the caller did not choose.
- **Result check.** The public operation applied to the result of a private operation, compared with the value the private operation was given.
- **Pairwise consistency test.** A signature made and verified with a key pair before the pair is first used or leaves the function that made it.
- **Key-pair validation.** The checks of SP 800-56B Rev. 2 §6.4.1 on a private key in Chinese Remainder Theorem form and its public key.
- **Public-key checks.** That `e` is odd and in range and that `n` is odd and of the stated size. **Partial public-key validation** adds the tests of SP 800-89 §5.3.3 that `n` is composite, is not a power of a prime and has no small factor.
- **Key handle.** The C object that holds one private key.
- **Approved-service gate, final state check, error state, testing interface.** As `prd/aes.md` defines them.
- **KTS-IFC.** The name the validation certificate gives to tested key transport with RSA. **ACVP.** The protocol by which NIST's server tests an algorithm implementation.
- **CNSA 1.0.** The profile of `prd/module.md` that follows the 2016 edition of CNSSP-15.

## Review scope

- `crates/oxicrypt-rsa`
- `crates/oxicrypt-ffi/src/lib.rs`: `oxi_rsa_*`
- `crates/oxicrypt-ffi/src/rsa.rs` (added by this feature)
- `crates/oxicrypt-ffi/include/oxicrypt.h`: `oxi_rsa_*`
- `oxicrypt/src/ops.rs`: `rsa_*`

Files that are not under review here change only as far as this document requires: the `Service` names, their `Display` text and the CNSA lists in `crates/oxicrypt-module/src/lib.rs`, the call sites in `crates/oxicrypt-dh` of the 3072-bit arithmetic, the ACVP harness handlers for RSA and KTS-IFC, the timing targets under `tools/ct-validation`, the lists of `tools/doc-guard`, `crates/oxicrypt-ffi/abi/v4.txt`, the declarations and pins of the `oxicrypt` crate, and the user documentation that describes RSA. The review of `oxicrypt-dh` is its own document.

## Standards

The text files of the standards library print exponents on the line: `216` is 2^16, `2nlen/ 2` is 2^(nlen/2), and `(me)d` is (m^e)^d. Quotations are copied as the files have them.

| Design call | Document and clause | Verbatim quote | What it decides |
|---|---|---|---|
| Key generation is an approved method | `NIST.FIPS-140-3-IG` C.E | "If the module generates RSA signature keys then this key generation procedure shall be an approved method. The approved methods are described in FIPS 186-5." | Generation follows FIPS 186-5 Appendix A.1 in every step, with no step left to a statement in the Security Policy. |
| Every size is tested | `NIST.FIPS-140-3-IG` C.F | "The RSA signature algorithm implementations shall be tested by an accredited testing lab for all implemented RSA modulus lengths where CAVP testing is available." | 2048, 3072 and 4096 are each registered with ACVP for key generation, signing and verification. |
| Every hash combination is tested | `NIST.FIPS-140-3-IG` C.B | "for higher level cryptographic algorithms that use these approved hash algorithms (e.g. RSA, … every implemented combination for which CAVP testing exists, shall, … be CAVP tested and validated on all of the module’s operating environments." | Each scheme is registered at each size with SHA-256, SHA-384 and SHA-512. |
| Miller-Rabin rounds, the floor | `NIST.FIPS-140-3-IG` C.F | "Vendors shall use at least as many Miller-Rabin tests with the randomly generated bases, as what is shown in Table B.1 of FIPS 186-5." | The bases are random and come from the DRBG. |
| Miller-Rabin rounds, the recommendation | `NIST.FIPS-140-3-IG` C.F | "This Implementation Guidance strongly recommends, but does not require that in the modules claiming compliance with FIPS 186-5 the vendor implements one of the following two solutions" | The module takes one of the two, so that no reviewer has to accept the declined recommendation. |
| Which of the two | `NIST.FIPS-140-3-IG` C.F | "Perform at least 25 Miller-Rabin tests with the randomly chosen Miller-Rabin bases." | 25 rounds on each generated prime at every size. No Lucas test is needed. |
| Which signature tests | `NIST.FIPS-140-3-IG` C.K | "CAVP tests done Feb 5, 2024, or later shall be FIPS 186-5 tests as opposed to FIPS 186-4 tests" | The ACVP registrations for RSA name FIPS 186-5. |
| Signing self-test | `NIST.FIPS-140-3-IG` 10.3.A | "if the module implements digital signature generation, the module shall have an RSA digital signature CAST. If a KAT is used, the RSA digital signature shall be pre-computed, generate an RSA digital signature using known data and key, and then compare the result" | A signing known-answer test runs at power-up. PKCS #1 v1.5 is the scheme, since its signature is a function of the key and message alone. |
| Verification self-test | `NIST.FIPS-140-3-IG` 10.3.A | "if the module implements digital signature verification, the module shall have an RSA digital signature CAST." | A verification known-answer test runs at power-up, and also refuses an altered signature. |
| How many sizes | `NIST.FIPS-140-3-IG` 10.3.A | "an RSA CAST shall be performed at a minimum on any one approved modulus size and hash size (if applicable) that is supported by the module." | One size would meet the clause. Rulings keep one of each test at each size. |
| A pairwise test is not a self-test | `NIST.FIPS-140-3-IG` 10.3.A | "The CMVP will not validate RSA digital signature algorithms as approved in modules that implement a pair-wise consistency test in lieu of a CAST." | The known-answer tests exist beside the pairwise consistency test, and neither stands in for the other. |
| When a pairwise test runs | `NIST.FIPS-140-3-IG` 10.3.A Additional Comment 1 | "The PCT shall be performed either prior to the first exportation or prior to the first operational use for module generated keys. PCT is not required by AS10.35 when importing a key or key pair from outside of the module’s cryptographic boundary." | Every generated pair is tested inside the function that generates it. The test on import is the module's own addition. |
| Form of the pairwise test | `NIST.FIPS-140-3-IG` 10.3.A Additional Comment 1 | "Note that a RSA PCT which satisfies TE10.35.02 (for signatures) also satisfies TE10.35.01 (for key transport), even if the intended usage is known (i.e., for signatures or key transport)." | One test serves both purposes: a signature is made and verified with the pair. For a key-transport key this is the only signature the key ever makes, and it does not leave the function. |
| Key transport is offered and not claimed | `NIST.CMVP.KTS-guidance-SP800-140Br1` KTS is NOT claimed, item 1 | "Authenticated encryption/decryption as a service (i.e., no establishment): The module offers as a service to an external operator (e.g., calling application) CAVP-tested algorithms" | The caller gives and receives the keying material, and the module neither uses it nor exports a key of its own with it. The Security Policy claims no key transport scheme for RSA-OAEP, gives no strength caveat for it, and carries the statement the guidance prescribes. |
| Key transport is tested | `NIST.FIPS-140-3-IG` D.G | "The implemented scheme shall be tested to SP 800-56Brev2. A KTS-IFC entry shall be added to the module’s validation certificate per SP 800-140B" | OAEP is registered with ACVP as KTS-IFC at the three sizes. |
| What the policy says of key transport | `NIST.FIPS-140-3-IG` D.G | "The Security Policy shall document the tested RSA modulus sizes, the method (from SP 800-56Brev2 Section 6.3) of RSA key generation, the tested key confirmation (if applicable) and assurances, … and whether the encapsulation, un-encapsulation or both methods are supported." | The Security Policy statements listed below. |
| The scheme is named | `NIST.FIPS-140-3-IG` D.G | "the Security Policy shall indicate the module’s support for the KTS-OAEP scheme and, if applicable, document the module’s readiness to use the transported key in a hybrid scheme defined in Section 9.3 of SP 800-56Brev2." | The policy names KTS-OAEP-basic. The module offers no hybrid scheme. |
| Encryption self-test | `NIST.FIPS-140-3-IG` D.G | "RSA encryption of keys is supported, the module shall have an RSA encryption of a vendor-selected message M pre-computed and then, prior to the use of the RSA encryption function, the module shall perform the RSA encryption again and compare" | An OAEP encryption known-answer test under a fixed seed runs at power-up. |
| Decryption self-test | `NIST.FIPS-140-3-IG` D.G | "If an RSA decryption of keys is supported (even in the case of RSADP CVL), the module shall have a CAST for the RSA decryption." | An OAEP decryption known-answer test runs at power-up. |
| The relief not relied on | `NIST.FIPS-140-3-IG` D.G | "using the same implementation (same hardware, same code for the RSA primitive computations) and the module is performing the signature generation self-test then it is not necessary to also perform a self-test for the key un-encapsulation scheme" | The signing test could stand in for the decryption test. Rulings keep both, so the self-tests do not depend on a laboratory agreeing that the code is the same. |
| The other padding | `NIST.FIPS-140-3-IG` D.G | "Any RSA-based key encapsulation/un-encapsulation algorithm that only uses a PKCS#1-v1.5 padding scheme and an RSA modulus that is at least 2048 bits long. … This allowance expires on December 31, 2023." | The module has no encryption with PKCS #1 v1.5 padding. |
| The signature primitive | `NIST.FIPS-140-3-IG` 2.4.B | "Shall only be used within the context of a FIPS 186-5 signature generation (enforced by the module in that this CVL is not used internally for other purposes; but if external / operator-accessible enforced by operator guidance within the Security Policy" | No service offers the private operation on a caller's integer. It is an entry point for tests, and `signaturePrimitive` is not registered. |
| The decryption primitive | `NIST.FIPS-140-3-IG` 2.4.B | "Shall only be used within the context of a SP 800-56Brev2 KTS (enforced by the module in that this CVL is not used internally for other purposes; but if external / operator-accessible enforced by operator guidance within the Security Policy" | The same for decryption: `decryptionPrimitive` is not registered. |
| No shared keys | `NIST.FIPS-140-3-IG` 2.4.A | "A non-approved cryptographic algorithm shall not share the same keys or CSPs that are used by an approved or allowed algorithm for any cryptographic operation in either the approved, or non-approved mode" | OAEP is an approved service or it is absent. It is not kept as a non-approved function on the module's keys. |
| What the caller does with OAEP | `NIST.FIPS-140-3-IG` 2.4.C | "the corresponding module service may still be considered approved (and if so, shall have an approved indicator per AS02.24) and the Security Policy shall clarify how to use the service in an approved manner" | The module cannot see what a caller encrypts. The Security Policy says that OAEP is approved for keying material. |
| Every service has an indicator | `NIST.FIPS-140-3-IG` 2.4.C Additional Comment 5 | "This IG makes it clear that an indicator is required for every approved security service as defined in Group 1, but not necessarily for services that fall under Groups 2-5." | The Security Policy states the indicator of each service of this family, a refused signature included. |
| Strength of transported keys | `NIST.FIPS-140-3-IG` D.B | "greater than the largest comparable strength of the implemented SSP establishment method, then the module certificate and Security Policy will be annotated with the applicable caveat per SP 800-140B: CMVP Security Policy Requirements" | The Security Policy gives 112, 128 and 152 bits as the strength of the algorithm at each size. The caveat belongs to an SSP establishment method the module claims, and it claims none in this family. |
| Public keys in the SSP table | `NIST.FIPS-140-3-IG` D.A Additional Comment 1 | "examples of PSPs include public cryptographic keys, public key certificates, self-signed certificates." | The module's public keys, a verifier's key and a recipient's key have rows as PSPs. |
| How random input is described | `NIST.FIPS-140-3-IG` D.H Additional Comment 2 | "The Security Policy shall state how the resulting symmetric key or seed is generated." | The Security Policy says how prime candidates are made from DRBG output. |
| When section 12 applies | `NIST.FIPS-140-3-IG` 12.A | "If a cryptographic module has been purposely designed, built and publicly documented to mitigate one or more specific attacks, this section is applicable and AS12.01 through AS12.04 (as applicable) shall be addressed" | Blinding, the result check and the single OAEP error are documented mitigations, so section 12 of the Security Policy addresses them. |
| What section 12 lists | `ISO.IEC.19790-2012` 7.12 | "If a cryptographic module is designed to mitigate one or more specific attack(s) not defined elsewhere in this International Standard, then the module’s supporting documents shall [12.02] enumerate the attack(s) the module is designed to mitigate." | The Security Policy enumerates faults in the private operation and the padding oracle of OAEP. |
| A failed test stops the module | `ISO.IEC.19790-2012` 7.10.1 | "If a cryptographic module fails a self-test, the module shall [10.07] enter an error state and shall [10.08] output an error indicator as specified in 7.3.3." | A failed pairwise consistency test and a failed result check put the module in the error state. |
| No output in the error state | `ISO.IEC.19790-2012` 7.10.1 | "The cryptographic module shall not [10.09] perform any cryptographic operations or output control and data via the control and data output interface while in an error state." | Every function of the family makes the final state check before it releases a key, a signature, a ciphertext, keying material or a verdict. |
| A test beyond those required | `ISO.IEC.19790-2012` 7.10.1 | "A cryptographic module may perform other pre-operational or conditional critical functions test in addition to the tests specified in this International Standard." | The result check and the import test are conditional tests of the module, and a failure of either is a self-test failure. |
| Intermediates of generation are secret | `ISO.IEC.19790-2012` 7.9.1 | "Hash values of passwords, RBG state information and intermediate key generation values shall [09.04] be considered as CSPs." | A prime candidate the search rejects is wiped like one it accepts. |
| Random values | `ISO.IEC.19790-2012` 7.9.2 | "If an approved security function, SSP generation or SSP establishment method requires random values, then an approved RBG shall [09.06] be used to provide these values." | The PSS salt, the OAEP seed and the blinding value are drawn inside the service from the module's DRBG. No service takes any of them from the caller. |
| Temporary values | `ISO.IEC.19790-2012` 7.9.7 | "Temporarily stored SSPs and other stored values owned by the module should be zeroised when they are no longer needed for future use." | At Level 1 this is a recommendation. The duty to destroy comes from the SP 800-56B rows below, and the module wipes every such value. |
| The public exponent | `NIST.FIPS.186-5` A.1.1 | "The exponent e shall be an odd positive integer such that: 216 < e < 2256." | Import, verification and the recipient-key constructor each refuse an `e` that is even or at most 2^16. Generation uses 65537. The upper bound holds for every `u64`. |
| The method | `NIST.FIPS.186-5` A.1.3 | "An approved method that satisfies the constraints of Appendix A.1.1 shall be used for the generation of IFC random primes p and q that are probably prime" | The primes are random probable primes, generated as A.1.3 prints. |
| The private exponent | `NIST.FIPS.186-5` A.1.1 | "The exponent d shall be a positive integer value such that 2nlen/ 2 < d < LCM(p – 1, q – 1), and … d = e–1 mod (LCM(p – 1, q – 1))." | `d` is the inverse of `e` modulo the least common multiple, and both bounds are checked. |
| A small `d` | `NIST.FIPS.186-5` A.1.1 | "In the extremely rare event that d ≤ 2nlen / 2, then new values for p, q, and d shall be determined." | Generation discards both primes and searches again. |
| Distance between the primes | `NIST.FIPS.186-5` A.1.1 | "The primes p and q shall be selected with the following constraints: … p – q … > 2(nlen / 2) – 100." | A `q` too close to `p` is discarded. The quotation leaves out the bars the standard prints round `p – q`. |
| Size of the primes | `NIST.FIPS.186-5` A.1.1 | "The private prime factor p shall be selected randomly and shall satisfy ( 2 )(2(nlen / 2) – 1) ≤ p ≤ (2nlen / 2– 1)" | A candidate below √2 · 2^(nlen/2 − 1) is discarded, so `n` always has `nlen` bits. The same holds for `q`. |
| Limit of the search for `p` | `NIST.FIPS.186-5` A.1.3 | "If (i ≥ 5 × nlen, then return (FAILURE, 0, 0)" | The search for `p` counts at most 5 · `nlen` candidates. A candidate redrawn before the count rises is not counted. |
| Limit of the search for `q` | `NIST.FIPS.186-5` A.1.3 | "If (i ≥ 10 × nlen, then return (FAILURE, 0, 0)" | The search for `q` counts at most 10 · `nlen` candidates. |
| Rounds, the standard's floor | `NIST.FIPS.186-5` B.3 | "Table B.1 lists the minimum number of iterations of the Miller-Rabin tests that shall be performed." | 25 rounds exceed every entry of the table for `p` and `q`. The module makes no auxiliary primes. |
| No Lucas test | `NIST.FIPS.186-5` B.3 | "This standard allows two alternatives for testing primality: either using several iterations of only the Miller-Rabin test or using the iterated Miller-Rabin test followed by a single Lucas test." | The module uses the Miller-Rabin test alone. |
| The generator's strength | `NIST.FIPS.186-5` A.1.3 | "security strength of the instance of the DRBG mechanism (see Section 8.4 in SP 800-90A, Rev. 1 [16]) used in the algorithm below shall be equal to or greater than the security strength associated with nlen as specified in SP 800-57, Part 1." | A generator below the strength of the size is refused before anything is drawn. |
| The strengths | `NIST.SP.800-56Br2` 6.3 | "Security Strengths Supported by Commonly Used Modulus Lengths … 2048 112 … 3072 128 … 4096 152" | 112, 128 and 152 bits. No DRBG has a strength of 152, so RSA-4096 asks for 192. |
| A signing key has one purpose | `NIST.FIPS.186-5` 5.1 | "An RSA digital signature key pair shall not be used for other purposes (e.g., key establishment)." | A signing key has no decryption function. |
| So has a key-transport key | `NIST.SP.800-56Br2` 6.1 | "One key pair shall not be used for different cryptographic purposes (for example, a digital-signature key pair shall not be used for key establishment or vice versa)" | A key-transport key has no signing function. The two are different types. |
| Sizes for signatures | `NIST.FIPS.186-5` 5.1 | "This standard specifies the use of a modulus whose bit length is an even integer and greater than or equal to 2048 bits." | No size below 2048 is offered, for verification either. |
| The salt | `NIST.FIPS.186-5` 5.4 | "For RSASSA-PSS, the length (in bytes) of the salt (sLen) shall satisfy 0 ≤ sLen ≤ hLen, where hLen is the length of the hash function output block (in bytes). This inequality shall also be checked during the signature verification process" | Signing uses a salt of `hLen` bytes. Verification accepts that length alone, which satisfies the inequality. |
| The mask function | `NIST.FIPS.186-5` 5.4.1 | "The mask generation function MGF1, to be used with RSASSA-PSS, is specified in Section B.2.1 of RFC 8017. This standard allows the use of SHAKE128 or SHAKE256 as alternative mask generation functions." | PSS uses MGF1. FIPS 186-5 does not fix its hash; the TLS row below does. |
| Random numbers | `NIST.FIPS.186-5` 5.4 | "Random numbers shall be generated using an approved random bit generator, as specified in SP 800-90A [16]." | The salt comes from the caller's instance of the module's DRBG. |
| The comparison method | `NIST.FIPS.186-5` 5.4 | "encoded messages EM and EM′ or 2) applying (a not specified) decoding operation. Step (h) above applies to the latter case." | PKCS #1 v1.5 verification compares encodings and parses nothing, so the parsing checks of step (h) do not arise. |
| Nothing but success is acceptance | `NIST.FIPS.186-5` 3.3 | "if a verification or assurance process fails, the digital signature shall be considered invalid." | An invalid key and a signature not below `n` share one code, a failed signature has another, and neither is a success. |
| What a verifier needs | `NIST.FIPS.186-5` 3.3 | "Before accepting the verified digital signature as valid, the verifier shall have (1) assurance of the signatory’s claimed identity, … (3) assurance of the validity of the public key, and (4) assurance that the claimed signatory actually possessed the private key" | The module checks the form of the key. Identity, possession and the rest of validity come from the certificate path, the rest of validity under the condition of SP 800-89 §5.2, and the Security Policy says so. |
| The verifier's plausibility tests | `NIST.SP.800-89` 5.3.3 | "Plausibility testing shall include the following tests, at a minimum: … The length of the modulus is one of the specified values in FIPS 186-3. … The value of the public exponent is in the valid range, as specified in FIPS 186-3. … The modulus and the public exponent are odd numbers." | These three are the public-key checks, and every verification makes them. |
| The remaining plausibility tests | `NIST.SP.800-89` 5.3.3 | "The modulus is composite, but not a power of a prime … The modulus has no factors smaller than 752." | The recipient-key constructor makes these as well. Verification does not (Rulings). |
| How the prime-power test is made | `NIST.SP.800-89` 5.3.3 | "This can be done by obtaining an output of COMPOSITE AND NOT A POWER OF A PRIME using the enhanced Miller-Rabin primality test in FIPS 186-3." | Partial public-key validation runs the enhanced Miller-Rabin test, whose bases come from a DRBG, so the recipient-key constructor takes one. The test is the one FIPS 186-5 Appendix B.3.2 prints. Its use on a modulus and its limit of 25 iterations are the module's (Rulings). |
| PKCS #1 v1.5 verification | `RFC.8017` 8.2.2 | "Apply the EMSA-PKCS1-v1_5 encoding operation (Section 9.2) to the message M to produce a second encoded message EM' of length k octets: … Compare the encoded message EM and the second encoded message EM'. If they are the same, output "valid signature"" | The verifier builds the encoding and compares the whole of it. |
| The one `DigestInfo` | `RFC.8017` B.1 | "Exception: When formatting the DigestInfoValue in EMSA-PKCS1-v1_5 (see Section 9.2), the parameters field associated with id-sha1, id-sha224, id-sha256, id-sha384, id-sha512, id-sha512/224, and id-sha512/256 shall have a value of type NULL." | The encoding the verifier builds has the NULL parameters. |
| The other `DigestInfo` | `RFC.5246` 4.7 | "For hash algorithms without parameters (which includes SHA-1), the DigestInfo.AlgorithmIdentifier.parameters field MUST be NULL, but implementations MUST accept both without parameters and with NULL parameters." | A TLS 1.2 verifier is asked to accept the form without NULL. The module does not (Rulings). |
| A signature integer out of range | `RFC.8017` 8.2.2 | "If RSAVP1 outputs "signature representative out of range", output "invalid signature" and stop." | A signature that is not below `n` is refused before the public operation. |
| The PSS salt is random | `RFC.8017` 9.1.1 | "Generate a random octet string salt of length sLen; if sLen = 0, then salt is the empty string." | Each signature draws a new salt. |
| What TLS 1.3 requires | `RFC.8446` 9.1 | "A TLS-compliant application MUST support digital signatures with rsa_pkcs1_sha256 (for certificates), rsa_pss_rsae_sha256 (for CertificateVerify and certificates), and ecdsa_secp256r1_sha256." | Both schemes are verified. |
| PSS in TLS | `RFC.8446` 4.2.3 | "The digest used in the mask generation function and the digest being signed are both the corresponding hash algorithm as defined in [SHS]. The length of the Salt MUST be equal to the length of the output of the digest algorithm." | MGF1 uses the hash of the message, and the salt is `hLen` bytes. |
| PKCS #1 v1.5 in TLS 1.3 | `RFC.8446` 4.2.3 | "These values refer solely to signatures which appear in certificates (see Section 4.4.2.2) and are not defined for use in signed TLS handshake messages" | A TLS 1.3 server signs with PSS. PKCS #1 v1.5 signing serves TLS 1.2 and certificates. |
| Verify after signing | `RFC.8446` C.3 | "Do you verify signatures after making them, to protect against RSA-CRT key leaks [FW15]?" | A checklist question, not a requirement. The result check answers it, and Rulings make it a conditional test. |
| KTS-OAEP-basic | `NIST.SP.800-56Br2` 9.2.3 | "KTS-OAEP-basic is the basic key-transport scheme in the KTS-OAEP family without key confirmation." | The module offers this scheme. No key confirmation is offered. |
| OAEP's hashes | `NIST.SP.800-56Br2` 9.2.1 | "The parties have agreed upon an approved hash function, hash, appropriate for use with the mask-generation function used by RSA-OAEP, as well as an approved hash function, H, used to hash the additional input" | Both are SHA-256. The label is the additional input. |
| What is encrypted | `NIST.SP.800-56Br2` 7.1.1 | "If m does not satisfy 1 < m < (n – 1), output an indication that m is out of range, and exit without further processing." | Encryption checks the encoded message against this range before the public operation. |
| The ciphertext range | `NIST.SP.800-56Br2` 7.1.2.3 | "If the ciphertext c does not satisfy 1 < c < (n – 1), output an indication that the ciphertext is out of range, and exit without further processing." | Decryption refuses a ciphertext of 0, 1, `n − 1` or more, as an erroneous input, before the private operation. |
| The recipient's key | `NIST.SP.800-56Br2` 6.4.2 | "another party shall have: … Assurance of the arithmetic validity of the other party’s public key before using it in a key-establishment transaction with its claimed owner" | A recipient's key is validated once, when its object is built, and encryption takes the object. |
| How it is validated | `NIST.SP.800-56Br2` 6.4.2.2 | "Plausibility tests shall include the tests specified in Section 5.3.3 of SP 800-89, with the caveat … that the bit length of the modulus shall be a length that is approved in this Recommendation." | Partial public-key validation is the five tests of SP 800-89 §5.3.3. |
| One decryption error | `NIST.SP.800-56Br2` 7.2.2.4 | "The type(s) of any error(s) found shall not be reported. … If DecryptErrorFlag = True, then output an indication of an (unspecified) decryption error, and exit without further processing." | Every failure of the decoding returns the same `InvalidInput`, and nothing else distinguishes them. |
| The same behaviour for each | `NIST.SP.800-56Br2` 7.2.2.4 | "A single error message should be employed and output the same way for each type of decryption error. There should be no difference in the observable behavior for the different RSA-OAEP decryption errors." | The decoding makes all its checks on every input and takes the same time whichever fails. |
| Generation ends in a test | `NIST.SP.800-56Br2` 6.3.1.3 | "Perform a pair-wise consistency test 19 by verifying that m = (me)d mod n for some integer m satisfying 1 < m < (n − 1). If an inconsistency is found, output an indication of a pair-wise consistency failure, and exit without further processing." | A key-transport key is tested before it is returned. The sign-and-verify test computes this identity on an encoded message. |
| Destruction in generation | `NIST.SP.800-56Br2` 6.3.1.3 | "shall destroy any local copies of p, q, dP, dQ, qInv, and d, as well as any other locally stored values used or produced during the execution of the routine. The destruction of these locally stored values shall occur prior to or during any exit from the routine" | Every local of key generation is wiped on every exit, a failed search included. |
| Destruction in encryption | `NIST.SP.800-56Br2` 7.2.2.3 | "shall destroy any local copies of sensitive input values (e.g., K and any sensitive portions of A), as well as any other potentially sensitive locally stored values used or produced during the execution of the routine … shall occur prior to or during any exit from the routine" | The seed, both masks, the data block and the encoded message are wiped on every exit. |
| Destruction in decryption | `NIST.SP.800-56Br2` 7.2.2.4 | "shall destroy any local copies of sensitive input values (including the private key and any sensitive portions of A), any locally stored portions of K, and any other potentially sensitive locally stored values … shall occur prior to or during any exit from the routine" | The same for decryption, and the keying material is handed over in a type that wipes itself. |
| The owner validates an imported pair | `NIST.SP.800-56Br2` 6.4.1.1 | "Assurance of key-pair validity shall be obtained by its owner prior to the first use of the key pair in a key-establishment transaction … Key-pair validation: A key pair shall be validated using one of the following methods:" | Import validates before the key exists as an object. A signing key is validated the same way. |
| Which validation | `NIST.SP.800-56Br2` 6.4.1.2.3 | "rsakpv1-crt is the key-pair validation method corresponding to rsakpg1-crt. … The steps are the same as in rsakpv1-basic except that in processing:" | Import runs rsakpv1-crt, so it takes `n`, `e`, `d`, `p`, `q`, `dP`, `dQ` and `qInv`. |
| Validation: the modulus | `NIST.SP.800-56Br2` 6.4.1.2.3 | "If npub ≠ p × q, or npub ≠ npriv, output an indication of an invalid key pair … If len(npub) ≠ nBits, output an indication of an invalid key pair … If nBits is not a positive even integer" | `n = p · q` and its length are checked. |
| Validation: the primes' size | `NIST.SP.800-56Br2` 6.4.1.2.1 | "If (p < ( 2)(2nBits/2−1)) or (p > 2nBits/2 – 1), output an indication of an invalid key pair … If (q < ( 2)(2nBits/2−1)) or (q > 2nBits/2 – 1), output an indication of an invalid key pair" | Both primes are in the range generation uses. |
| Validation: distance and `e` | `NIST.SP.800-56Br2` 6.4.1.2.1 | "p – q … ≤ 2(nBits/2−100), output an indication of an invalid key pair … If GCD (p – 1, epub) ≠ 1, output an indication of an invalid key pair … If GCD (q – 1, epub) ≠ 1, output an indication of an invalid key pair" | The distance and both greatest common divisors are checked. |
| Validation: primality | `NIST.SP.800-56Br2` 6.4.1.2.1 | "Apply an approved primality test* to the factor p … Apply an approved primality test* to the factor q" | Both primes are tested with the Miller-Rabin test, with bases from the DRBG import is given. |
| Validation: how sure | `NIST.SP.800-56Br2` 6.4.1.2.1 | "The probability that p or q may be incorrectly classified as prime by the test used in step 5 shall be less than or equal to 2–ES(nBits)." | 56, 64 and 76 rounds, since a round errs with probability at most one quarter. |
| Validation: `d` | `NIST.SP.800-56Br2` 6.4.1.2.1 | "Check that the private exponent d satisfies … 2nBits/2 < d < LCM (p – 1, q – 1). … 1 = (d × epub) mod LCM (p – 1, q – 1)." | A key whose `d` is the inverse modulo (p − 1)(q − 1) and not below the least common multiple is refused. |
| Validation: the other three | `NIST.SP.800-56Br2` 6.4.1.2.3 | "1 < dP < (p – 1). … 1 < dQ < (q – 1). … 1 < qInv < p. … 1 = (dP × efixed) mod (p – 1). … 1 = (dQ × efixed) mod (q – 1). … 1 = (qInv × q) mod p." | Each of `dP`, `dQ` and `qInv` is checked for range and for its relation. |
| The module's generator makes the key | `NIST.SP.800-133r2` 4 | "Random bit strings required for the generation of cryptographic keys shall be obtained from the output of an approved random bit generator (RBG)" | Prime candidates come from a DRBG of the module, as `prd/drbg.md` specifies for every service that takes one. |
| RSA-2048 and time | `NIST.SP.800-57pt1r5` 5.6.3 | "Security strength time frames … Applying protection Disallowed 112 Acceptable Processing Legacy use" | The table ends 112-bit strength for new protection after 2030. The Security Policy says so, and verification continues as legacy use. |
| Sizes for signing and verifying | `NIST.SP.800-131Ar2` 3 | "RSA: The length of the modulus n shall be 2048 bits or more to meet the minimum security-strength requirement of 112 bits for Federal Government use." | 2048 bits is the smallest size, and it is approved for both operations. |
| CNSA 1.0: signatures | `CNSS.CNSSP-15-20161020` Annex B | "FIPS PUB 186-4 Minimum 3072 bit- … modulus to protect … digital signatures up to TOP" | The CNSA 1.0 profile refuses RSA-2048. |
| CNSA 1.0: the hash | `CNSS.CNSSP-15-20161020` Annex B | "FIPS PUB 180-4 Use SHA-384 to … protect up to TOP" | The CNSA 1.0 profile admits an RSA service only when its hash is SHA-384. |
| ACVP modes | `NIST.ACVP.draft-celi-acvp-rsa` 5 | ""keyGen" … "sigGen" … "sigVer" … "signaturePrimitive" … "decryptionPrimitive"" | The harness registers "keyGen", "sigGen" and "sigVer". It does not register the two primitive modes (Rulings). |
| ACVP sizes for verification | `NIST.ACVP.draft-celi-acvp-rsa` 7.7.3 | "RSA sigVer FIPS186-5 Capabilities Table … supported modulo sizes … {2048, 3072, 4096}" | The three sizes can each be registered. |
| ACVP key transport | `NIST.ACVP.draft-hammett-acvp-kas-ifc` 7.7.1 | "KTS-OAEP-basic - requires ktsMethod" | The scheme the module offers is the one ACVP tests under KTS-IFC. |
| ACVP key generation method | `NIST.ACVP.draft-hammett-acvp-kas-ifc` 7.5 | "At least one key generation method is REQUIRED within the array. … rsakpg1-crt - An RSA key pair with a private key in the Chinese Remainder Theorem format, and with a fixed public exponent." | The registration names rsakpg1-crt, which is generation with a fixed public exponent, 65537. |

## User outcomes

- **A TLS implementation** verifies the RSA signature on a certificate or in a handshake and gets one of three answers that cannot be confused: success, a signature that does not verify, or an input that is not a valid key or signature. It does so for PKCS #1 v1.5 and PSS, at each of the three sizes, with SHA-256, SHA-384 or SHA-512. In Rust, success is `Ok(())` and nothing else is.
- **A TLS server** imports the private key of its certificate as a signing key and signs handshakes with PSS. The salt is the module's. The server cannot read the private key back, copy the key, supply the salt, or decrypt with the key.
- **A signer** generates a signing key in the module, reads its public key, and signs with either scheme and any of the three hashes.
- **A key-transport recipient** generates or imports a key-transport key and decrypts keying material that a sender encrypted to its public key. It gets the keying material in a type that wipes itself, or one error that does not say which check failed. It cannot sign with the key.
- **A key-transport sender** encrypts keying material to a recipient's public key, which the module validates first.
- **A C caller** does all of this through key handles and the general DRBG handle `OxiDrbg`, with the checks in the order `prd/drbg.md` gives. A **Rust caller** does it through the `oxicrypt` crate with the same services, checks and refusals.
- **An operator** on the CNSA 1.0 profile signs and verifies with RSA-3072 and RSA-4096 under SHA-384, with a DRBG that profile admits, and generates and imports signing keys of those sizes. Every other RSA service is refused there with `AlgorithmRestricted`.
- **An operator** whose module has computed a wrong private-key result, or has failed a pairwise consistency test, sees `ConditionalTestFailed` once and `NotOperational` from every later call. A key the operator tried to import that is not a valid key is refused with `InvalidInput`, and the module keeps running.
- **A laboratory** drives fixed-key, fixed-salt and fixed-seed computations through testing interfaces that the validated library does not contain.

## Interfaces

Names are given for 2048 bits. Each has a 3072 and a 4096 form, with 384 and 512 bytes in place of 256, 192 and 256 in place of 128, and 318 and 446 in place of 190.

### `oxicrypt-rsa`: verification

```rust
#[non_exhaustive] pub enum RsaHash { Sha256, Sha384, Sha512 }
#[non_exhaustive] pub enum SignatureError { Mismatch, Module(Error) }
pub fn pkcs1_v15_verify_2048(hash: RsaHash, n: &[u8; 256], e: u64, message: &[u8], signature: &[u8; 256]) -> Result<(), SignatureError>;
pub fn pss_verify_2048(hash: RsaHash, n: &[u8; 256], e: u64, message: &[u8], signature: &[u8; 256]) -> Result<(), SignatureError>;
```

- Each combination of scheme, size and hash is a service: `Service::RsaPkcs1v15Verify2048Sha256`, `Service::RsaPssVerify2048Sha384` and so on, eighteen for verification. The verification services that hash with SHA-256 have the values 154 and 155 at 2048 bits, 164 and 165 at 3072 and 174 and 175 at 4096, and the signing services that hash with SHA-256 the values 151, 152, 161, 162, 171 and 172. `RsaKeygen<bits>` is 150, 160 and 170 and `RsaOaep<bits>` is 153, 163 and 173. Import of a signing key is `RsaKeyImport<bits>`, and generation and import of a key-transport key are `RsaTransportKeygen<bits>` and `RsaTransportKeyImport<bits>`. Every other RSA service has a value of its own that no service has held, fixed in the enum by the build that adds it.
- In order: the approved-service gate for the service the arguments select; the public-key checks, the check that the signature as an integer is below `n`, the hash of the message, the public operation and the comparison, which stop at the first failure and hold their result; the final state check, which precedes every answer but the gate's; then `Err(SignatureError::Module(Error::InvalidInput))` for a key that failed its checks, a signature not below `n` or a message the hash refuses, `Err(SignatureError::Mismatch)` for a signature that does not verify, or `Ok(())`.
- The public-key checks: `e` is odd and greater than 2^16, `n` is odd, and the top bit of `n` is set.
- The module parses no certificate and no `SubjectPublicKeyInfo`. A caller that verifies for a protocol decides four things the module cannot see: that the key is trusted, by the checks of its certificate path, that the scheme and hash are ones the key's algorithm identifier allows, that any PSS parameters the identifier carries are the hash, the same hash for MGF1 and a salt of the hash's length, and that `message` is the exact bytes the protocol signs.
- PKCS #1 v1.5 verification builds the encoded message of RFC 8017 §9.2 for the hash, with NULL parameters in its `DigestInfo`, and compares all `k` bytes with the result of the public operation.
- PSS verification follows RFC 8017 §9.1.2 with MGF1 over the same hash and a salt of exactly `hLen` bytes. An encoded message that does not have that form is a mismatch.
- The message is hashed through the forms of `oxicrypt-sha` that take the proof of the enclosing service's own gate, so a profile that refuses a hash as a service of its own does not refuse a signature it admits. Every comparison of bytes in the crate is made by `oxicrypt_module::ct_eq`: the two verifications, the result check and the OAEP decoding call it, and the crate has no comparison of its own.
- `SignatureError::Module` carries every refusal. A mismatch is not a variant of `oxicrypt_module::Error`, as `MacError` of `prd/hash-and-hmac.md` is not.

### `oxicrypt-rsa`: signing keys

```rust
pub struct RsaSigningKey2048 { /* n, e, p, q, dP, dQ, qInv */ }
pub struct RsaPrivateComponents2048<'a> {
    pub n: &'a [u8; 256], pub e: u64, pub d: &'a [u8; 256],
    pub p: &'a [u8; 128], pub q: &'a [u8; 128],
    pub dp: &'a [u8; 128], pub dq: &'a [u8; 128], pub qinv: &'a [u8; 128],
}
impl RsaSigningKey2048 {
    pub fn generate<R: Rbg>(rbg: &mut R) -> Result<Self, Error>;
    pub fn import<R: Rbg>(components: &RsaPrivateComponents2048<'_>, rbg: &mut R) -> Result<Self, Error>;
    pub fn sign_pkcs1_v15<R: Rbg>(&self, rbg: &mut R, hash: RsaHash, message: &[u8]) -> Result<[u8; 256], Error>;
    pub fn sign_pss<R: Rbg>(&self, rbg: &mut R, hash: RsaHash, message: &[u8]) -> Result<[u8; 256], Error>;
    pub fn modulus(&self) -> Result<[u8; 256], Error>;
    pub fn public_exponent(&self) -> Result<u64, Error>;
}
```

- `RsaSigningKey2048` implements none of `Clone`, `Copy`, `PartialEq`, `Eq`, `Hash`, `Display`, `Deref` and `AsRef<[u8]>`. Its `Debug` prints the type name. It wipes every private value when dropped. It has no accessor for a private value and no decryption function.
- `generate`, under `Service::RsaKeygen2048`, makes a key whose public exponent is 65537: the gate; `RbgTooWeak` for a generator below 112 bits, 128 for 3072 and 192 for 4096; the search for `p` and then for `q` as FIPS 186-5 Appendix A.1.3 prints it, with 25 Miller-Rabin rounds on each candidate that reaches the test and bases from the generator; `d` modulo the least common multiple and, when `d` is at or below 2^(nlen/2), a new search for both primes; `dP`, `dQ` and `qInv`; the pairwise consistency test; the final state check. A search that reaches its limit of 5 · `nlen` candidates for `p` or 10 · `nlen` for `q` wipes what it holds and returns `Error::Rbg(RbgError::OutputRejected)` with the module operational. A generator error is returned as it is. A failed pairwise test wipes the pair, enters the error state and returns `ConditionalTestFailed`.
- `import`, under `Service::RsaKeyImport2048`: the gate; key-pair validation by rsakpv1-crt, in the printed order of its steps and stopping at the first that fails, with `InvalidInput` for any failure and the module operational; `RbgTooWeak`, which is checked when validation reaches the first of its two primality tests, the only steps that draw, and so follows the steps printed before them and precedes those printed after (the target strength `s` is the strength of the key's size, the fixed exponent is the `e` given, and the one `n` and `e` given serve as both the public and the private copy, so the steps that compare the copies hold by construction); the pairwise consistency test, whose failure enters the error state and returns `ConditionalTestFailed`; the final state check. The primality tests run 56 rounds at 2048 bits, 64 at 3072 and 76 at 4096. The values given are read once into the key and no temporary copy of them outlives the call.
- The pairwise consistency test signs a fixed message with PKCS #1 v1.5 and SHA-384 through the path every signature takes, blinding included, and verifies it with the public key. It uses SHA-384 at every size and under every profile. It runs under the service that generates or imports the key and is refused by no profile.
- **The private operation.** Every private-key operation, in signing, in decryption and in the pairwise consistency test, draws a value `r` from the caller's generator, uniform among the integers from 2 to `n − 2` that have an inverse modulo `n`, multiplies its input by `r^e` modulo `n`, computes through `p` and `q`, multiplies the result by the inverse of `r` modulo `n`, and then makes the result check. A new `r` is drawn for each operation and no `r` is kept. A draw of the modulus's length that is outside the range, or that has no inverse, is wiped and another is drawn. After 100 such draws the operation returns `Rbg(OutputRejected)` with the module operational. The fixed value of a known-answer test is in the range and has an inverse. The inverse is computed with no branch and no memory access that depends on `r` or on the key. `r`, `r^e` and the inverse are wiped before every return. `RbgTooWeak` is returned for a generator below the strength the key's size requires, before any draw. A known-answer test runs the same code with a fixed `r`, through a function private to the crate.
- `sign_pkcs1_v15`, under the service the size and hash select, for example `Service::RsaPkcs1v15Sign2048Sha384`: the gate; the hash of the whole message, once, with `InvalidInput` for a message the hash refuses; `RbgTooWeak`; the encoding of RFC 8017 §9.2; the private operation; the final state check.
- `sign_pss`, under for example `Service::RsaPssSign2048Sha256`: the gate; the hash of the message; `RbgTooWeak`; a salt of `hLen` bytes from the generator; the encoding of RFC 8017 §9.1.1 with MGF1 over the same hash; the private operation; the final state check. The salt, both masks, the data block and the encoded message are wiped before every return.
- A failed result check, in either function, wipes the signature it would have returned, enters the error state and returns `ConditionalTestFailed`.
- `modulus` and `public_exponent` make the final state check and return a copy.

### `oxicrypt-rsa`: key transport

```rust
pub struct RsaKeyTransportKey2048 { /* n, e, p, q, dP, dQ, qInv */ }
pub struct KeyingMaterial { /* at most 446 bytes */ }
impl KeyingMaterial { pub fn as_bytes(&self) -> &[u8]; }
impl RsaKeyTransportKey2048 {
    pub fn generate<R: Rbg>(rbg: &mut R) -> Result<Self, Error>;
    pub fn import<R: Rbg>(components: &RsaPrivateComponents2048<'_>, rbg: &mut R) -> Result<Self, Error>;
    pub fn decrypt_oaep<R: Rbg>(&self, rbg: &mut R, label: &[u8], ciphertext: &[u8; 256]) -> Result<KeyingMaterial, Error>;
    pub fn modulus(&self) -> Result<[u8; 256], Error>;
    pub fn public_exponent(&self) -> Result<u64, Error>;
}
pub struct RsaRecipientKey2048 { /* n, e */ }
impl RsaRecipientKey2048 {
    pub fn new<R: Rbg>(rbg: &mut R, n: &[u8; 256], e: u64) -> Result<Self, Error>;
    pub fn encrypt_oaep<R: Rbg>(&self, rbg: &mut R, label: &[u8], keying_material: &[u8]) -> Result<[u8; 256], Error>;
}
```

- `RsaKeyTransportKey2048` and `KeyingMaterial` have the trait rules of `RsaSigningKey2048`. The key has no signing function. `KeyingMaterial` wipes itself when dropped.
- `generate` and `import` are those of the signing key, under `Service::RsaTransportKeygen2048` and `Service::RsaTransportKeyImport2048`. Their pairwise consistency test is the same one.
- `RsaRecipientKey2048` holds a recipient's public key that has passed partial public-key validation. It holds no secret, and it is `Clone` and prints `n` and `e` under `Debug`. `new`, under `Service::RsaOaep2048`: the gate; the public-key checks, with `InvalidInput`; `RbgTooWeak`; the composite, prime-power and small-factor tests of SP 800-89 §5.3.3, by the enhanced Miller-Rabin test of FIPS 186-5 Appendix B.3.2 with bases from the generator and a limit of 25 iterations, which ends, and the key passes, at the first answer that the modulus is composite and not a power of a prime, with `InvalidInput` when the test answers probably prime after 25 iterations, when it answers composite with a factor, or when the modulus is divisible by a small prime; the final state check. The tests run once, when the key is built, and no encryption repeats them.
- `encrypt_oaep`, under `Service::RsaOaep2048`: the gate; `InvalidInput` for keying material longer than 190 bytes, or a label the hash refuses; `RbgTooWeak`; a seed of 32 bytes from the generator; the encoding of RFC 8017 §7.1.1; the check that the encoded message as an integer `m` satisfies 1 < m < n − 1; the public operation; the final state check. The seed, both masks, the data block and the encoded message are wiped before every return.
- `decrypt_oaep`, under the same service: the gate; `InvalidInput` for a ciphertext that as an integer is at most 1 or at least `n − 1`, or a label the hash refuses; `RbgTooWeak`; the private operation, whose failed result check enters the error state and returns `ConditionalTestFailed`; the decoding of RFC 8017 §7.1.2, which makes every one of its checks on every input, accumulates one flag, and writes nothing that depends on which check failed; the final state check; then `InvalidInput` for a decoding that failed, or the keying material. Every local is wiped before every return.
- Keying material has no shortest length. Encryption accepts none at all, and a ciphertext that decodes to no bytes is a success.
- The label hash and MGF1 use SHA-256 at every size.

### Self-tests

```rust
pub fn self_test() -> Result<(), SelfTestFailure>;
pub const KATS: &[KatEntry];
```

- `KATS` registers, for each size, a signing known-answer test, a verification known-answer test, an OAEP encryption known-answer test and an OAEP decryption known-answer test: twelve entries. `self_test` runs them all.
- The signing test signs a fixed message with a fixed key by PKCS #1 v1.5 with SHA-256, through the private operation with a fixed blinding value, and compares the signature with a stored one. The verification test verifies a stored signature and refuses the same signature with one bit changed.
- The encryption test encrypts fixed keying material under a fixed seed and compares the ciphertext with a stored one. The decryption test decrypts a stored ciphertext and compares the keying material.
- The fixed keys, the seed, the blinding value of each signing and decryption test and the stored answers are in the crate. The verification test uses PKCS #1 v1.5 with SHA-256. Functions private to the crate give the tests their fixed seed and their keys without validation. The vector manifest names where each stored answer comes from.

### Testing interfaces

Compiled only under `testing-interfaces` and hidden, each admitted by `require_self_test_started` and none by a profile. A `compile_fail` doctest per name shows that a build without the feature does not have it.

- `pkcs1_v15_verify_2048_internal` and `pss_verify_2048_internal`, with the signatures of the two services, which are the services without the profile gate. The ACVP harness answers `testPassed: true` for `Ok(())`, and `testPassed: false` for `Mismatch` and for `Module(Error::InvalidInput)`. Any other error fails the run.
```rust
pub struct RsaOwnedComponents2048 { /* the eight values, owned; wiped when dropped; no Clone, Debug prints the name */ }
impl RsaOwnedComponents2048 { pub fn as_components(&self) -> RsaPrivateComponents2048<'_>; }
pub fn signing_key_from_components_2048(c: &RsaPrivateComponents2048<'_>) -> Result<RsaSigningKey2048, Error>;
pub fn transport_key_from_components_2048(c: &RsaPrivateComponents2048<'_>) -> Result<RsaKeyTransportKey2048, Error>;
pub fn sign_pkcs1_v15_2048_internal<R: Rbg>(key: &RsaSigningKey2048, rbg: &mut R, hash: RsaHash, message: &[u8]) -> Result<[u8; 256], Error>;
pub fn sign_pss_2048_with_salt<R: Rbg>(key: &RsaSigningKey2048, rbg: &mut R, hash: RsaHash, message: &[u8], salt: &[u8]) -> Result<[u8; 256], Error>;
pub fn oaep_encrypt_2048_with_seed(n: &[u8; 256], e: u64, label: &[u8], keying_material: &[u8], seed: &[u8; 32]) -> Result<[u8; 256], Error>;
pub fn oaep_decrypt_2048_internal<R: Rbg>(key: &RsaKeyTransportKey2048, rbg: &mut R, label: &[u8], ciphertext: &[u8; 256]) -> Result<KeyingMaterial, Error>;
pub fn signature_primitive_2048<R: Rbg>(key: &RsaSigningKey2048, rbg: &mut R, m: &[u8; 256]) -> Result<[u8; 256], Error>;
pub fn decryption_primitive_2048<R: Rbg>(key: &RsaKeyTransportKey2048, rbg: &mut R, c: &[u8; 256]) -> Result<[u8; 256], Error>;
pub fn generate_2048_with_components<R: Rbg>(rbg: &mut R) -> Result<RsaOwnedComponents2048, Error>;
```

- The two `_from_components` functions build a key with no validation and no pairwise test. No function turns a key of one purpose into the other.
- `sign_pkcs1_v15_2048_internal` and `sign_pss_2048_with_salt` are the signing services without the profile gate, the second with a salt of `hLen` bytes from the caller. They serve ACVP signature generation.
- Each of these that runs a private operation draws its blinding value from a generator the test gives it, as the services do: `sign_pkcs1_v15_2048_internal`, `sign_pss_2048_with_salt`, `oaep_decrypt_2048_internal` and the two primitives take `rbg: &mut R` as their first argument after the key.
- `oaep_encrypt_2048_with_seed` makes the public-key checks and the range check of the service and not the composite, prime-power and small-factor tests, which need a generator. `oaep_decrypt_2048_internal` is the decryption service without the profile gate. They serve ACVP key transport.
- `signature_primitive_2048` and `decryption_primitive_2048` are the private operation with its result check on a caller's integer, `InvalidInput` for an integer out of range. They are entry points for the crate's tests and the timing tool. The ACVP harness registers neither primitive mode. The second returns a secret by value, which only a testing interface does.
- `generate_2048_with_components` generates as the service does and returns the eight values, because ACVP key generation reports them.
- `pow_secret_2048(base, exponent, modulus)` and its forms at 1024, 1536, 3072 and 4096 bits, `crt_private_operation_2048(key, r, c)`, which is the private operation on a key object under a blinding value the tool gives, and `blind_inverse_2048(r, n)`, the operations the timing tool measures. Each gives its result to `core::hint::black_box` and returns no value on success. `crt_private_operation_2048` and `blind_inverse_2048` return `InvalidInput` for a value out of range or an `r` that has no inverse, and a failed result check in the first enters the error state and returns `ConditionalTestFailed`, as in every private operation.

### The arithmetic

- The big-integer types of 1024, 1536, 2048, 3072 and 4096 bits, their Montgomery contexts, and every function on them are private to `oxicrypt-rsa`. So are the prime search, the encodings of PKCS #1 v1.5, PSS and OAEP, and MGF1. The services above and the testing interfaces are the only ways to them from outside the crate.
- The exception is the 3072-bit integer type `U3072`, its Montgomery context `MontCtx3072`, and the functions on them that `oxicrypt-dh` calls. They are public and hidden from the documentation, the crate's `lib.rs` lists each by name with the reason, and no other crate in the boundary names them.
- The integer and context types implement neither `Copy` nor `Clone`, wipe their limbs when dropped, and print only their type name under `Debug`.
- The Montgomery multiplication, the reductions modulo `p` and `q`, the exponentiation with a secret exponent and the recombination of the two halves contain no branch and no memory access whose condition or address depends on a value derived from a private key, a prime candidate, a blinding value or a message under decryption. The exponentiation `r^e`, the two blinding multiplications and the result check of a decryption are in this rule: their timing may depend on the public exponent and on nothing else. A final subtraction is made by a masked selection.
- Exponentiation with the public exponent and the Miller-Rabin test on a public modulus in partial public-key validation need not run in constant time.
- The module `seam` is compiled only for tests and under `fault-injection`. The crate has one module per concern, and the three sizes are instances of one implementation.

### The C interface

Every function follows the order of checks of `prd/drbg.md`: pointers and lengths, then overlapping ranges; the module state; the profile for the algorithm and then for the DRBG; a handle inherited from another process; a handle in use; the inputs, then a DRBG that is too weak; the operation. Key handles have the header the AES key handles have, a kind and a magic number, with a kind for each size and purpose. A handle of another kind returns `InvalidInput = 5`. Memory that cannot be had returns `Internal = 255`, the module state is read again before `*out` is written, and free wipes the whole allocation. A key is only read by the calls that use it, so its handle has no busy guard and any number of threads may use it at once, except free. A key of this family is not built in place as an AES key is: the Rust constructor returns it, it is copied into the handle's allocation, and the copy the constructor returned is wiped when it drops. Outputs are staged and written by `write_all`, which reads the state again and zeroes what it had written when a copy is refused.

```c
int oxi_rsa_pkcs1_v15_verify_2048_sha256(const uint8_t *n, uint64_t e, const uint8_t *msg, size_t msg_len, const uint8_t *sig);
int oxi_rsa_pss_verify_2048_sha256(const uint8_t *n, uint64_t e, const uint8_t *msg, size_t msg_len, const uint8_t *sig);

int oxi_rsa_2048_private_key_new_generate_rbg(OxiDrbg *drbg, OxiRsaPrivateKey2048 **out);
int oxi_rsa_2048_private_key_new_import_rbg(const uint8_t *n, uint64_t e, const uint8_t *d, const uint8_t *p, const uint8_t *q, const uint8_t *dp, const uint8_t *dq, const uint8_t *qinv, OxiDrbg *drbg, OxiRsaPrivateKey2048 **out);
void oxi_rsa_2048_private_key_free(OxiRsaPrivateKey2048 *key);
int oxi_rsa_2048_modulus(const OxiRsaPrivateKey2048 *key, uint8_t *modulus_out);
int oxi_rsa_2048_public_exponent(const OxiRsaPrivateKey2048 *key, uint64_t *e_out);
int oxi_rsa_2048_sign_pkcs1_v15_sha256_rbg(const OxiRsaPrivateKey2048 *key, OxiDrbg *drbg, const uint8_t *msg, size_t msg_len, uint8_t *sig_out);
int oxi_rsa_2048_sign_pss_sha256_rbg(const OxiRsaPrivateKey2048 *key, OxiDrbg *drbg, const uint8_t *msg, size_t msg_len, uint8_t *sig_out);

int oxi_rsa_2048_transport_key_new_generate_rbg(OxiDrbg *drbg, OxiRsaTransportKey2048 **out);
int oxi_rsa_2048_transport_key_new_import_rbg(const uint8_t *n, uint64_t e, const uint8_t *d, const uint8_t *p, const uint8_t *q, const uint8_t *dp, const uint8_t *dq, const uint8_t *qinv, OxiDrbg *drbg, OxiRsaTransportKey2048 **out);
void oxi_rsa_2048_transport_key_free(OxiRsaTransportKey2048 *key);
int oxi_rsa_2048_transport_key_modulus(const OxiRsaTransportKey2048 *key, uint8_t *modulus_out);
int oxi_rsa_2048_transport_key_public_exponent(const OxiRsaTransportKey2048 *key, uint64_t *e_out);
int oxi_rsa_2048_transport_key_oaep_decrypt_sha256_rbg(const OxiRsaTransportKey2048 *key, OxiDrbg *drbg, const uint8_t *label, size_t label_len, const uint8_t *ct, uint8_t *out, size_t out_max_len, size_t *out_len);

int oxi_rsa_2048_recipient_key_new_rbg(OxiDrbg *drbg, const uint8_t *n, uint64_t e, OxiRsaRecipientKey2048 **out);
void oxi_rsa_2048_recipient_key_free(OxiRsaRecipientKey2048 *key);
int oxi_rsa_2048_recipient_key_oaep_encrypt_sha256_rbg(const OxiRsaRecipientKey2048 *key, OxiDrbg *drbg, const uint8_t *label, size_t label_len, const uint8_t *msg, size_t msg_len, uint8_t *ct_out);
```

- The two verification functions, the PKCS #1 v1.5 signing function and the PSS signing function each have a `_sha384` and a `_sha512` form: `oxi_rsa_pss_verify_2048_sha384`, `oxi_rsa_2048_sign_pkcs1_v15_sha512_rbg`, `oxi_rsa_2048_sign_pss_sha384_rbg` and so on. OAEP has the `_sha256` form alone.
- Every function that runs a private operation takes a DRBG for the blinding value, an `OxiDrbg` or, in the deprecated key generation and PSS signing, the typed handle they keep, and returns the DRBG's codes and `RbgTooWeak = 31` as the functions that draw a salt or a seed do.
- `OxiRsaRecipientKey2048` is the handle of a recipient's validated public key. Its constructor runs the checks of `RsaRecipientKey2048::new` and returns `InvalidInput = 5` for a key that fails them. Encryption takes the handle.
- `OxiRsaPrivateKey2048` is the handle of a signing key and `OxiRsaTransportKey2048` of a key-transport key. A function given the handle of the other purpose, or of another size, returns `InvalidInput = 5` and leaves the handle alone.
- A verification function returns, in order: `NullPointer = 10`; `InvalidInput = 5` for a length above `SIZE_MAX / 2`; `NotOperational = 1`; `AlgorithmRestricted = 6`; then, after the work is done and its result held, `NotOperational = 1` from the final state check; `InvalidInput = 5` for a public key that fails its checks, for a signature not below `n`, and for a message the hash refuses; `TagMismatch = 22` for a signature that does not verify; `Ok = 0`.
- Key generation, import, signing, decryption, the recipient-key constructor and OAEP encryption return the codes of the DRBG handle as `oxi_aes_gcm_seal` does, and `RbgTooWeak = 31` after the checks of their other inputs that need no draw, which are the lengths, the public-key checks, the ciphertext range and the steps of key-pair validation printed before the primality tests. Key generation returns `RbgOutputRejected = 35` when a search has reached its limit. Import returns `InvalidInput = 5` for a key that fails validation.
- `ConditionalTestFailed = 3`, with the module in its error state, is returned for a failed pairwise consistency test and for a failed result check.
- `oxi_rsa_2048_transport_key_oaep_decrypt_sha256_rbg` returns `InvalidInput = 5` for an `out_max_len` below 190, for a ciphertext out of range and for every failure of the decoding, and on any other return than `Ok = 0` leaves `out` and `*out_len` untouched, or zeroed when the copy that follows one already made is refused. The header says that `out` then holds keying material, which the caller wipes after use.
- These functions of earlier ABI numbers stay declared until ABI 5, deprecated, and keep working with a typed DRBG handle, as `prd/drbg.md` provides: `oxi_rsa_2048_private_key_new_generate`, which makes a signing key and returns `InvalidInput = 5` for an `e` other than 65537, `oxi_rsa_2048_sign_pss_sha256`, which draws its blinding value from the same handle as its salt, and `oxi_rsa_2048_oaep_encrypt_sha256`, which takes `n` and `e` and runs the recipient-key checks on each call. They make the checks of their `_rbg` forms in the same order.
- `oxi_rsa_2048_oaep_decrypt_sha256` and `oxi_rsa_2048_sign_pkcs1_v15_sha256` stay declared until ABI 5 and are marked deprecated in the header, each naming its replacement. The first takes a key of the wrong purpose and both take no DRBG, so neither can run a blinded private operation. Every call that passes its pointer and state checks returns `AlgorithmRestricted = 6` under every profile, and it computes nothing. The header says that from this function the code means the function is retired.

### The `oxicrypt` crate

```rust
pub enum RsaHash { Sha256, Sha384, Sha512 }
impl Module {
    pub fn rsa_pkcs1_v15_verify_2048(&self, hash: RsaHash, n: &[u8; 256], e: u64, message: &[u8], signature: &[u8; 256]) -> Result<(), Error>;
    pub fn rsa_pss_verify_2048(&self, hash: RsaHash, n: &[u8; 256], e: u64, message: &[u8], signature: &[u8; 256]) -> Result<(), Error>;
    pub fn rsa_2048_generate(&self, drbg: &mut Drbg) -> Result<RsaPrivateKey2048, Error>;
    pub fn rsa_2048_import(&self, components: &RsaPrivateComponents2048<'_>, drbg: &mut Drbg) -> Result<RsaPrivateKey2048, Error>;
    pub fn rsa_2048_transport_generate(&self, drbg: &mut Drbg) -> Result<RsaTransportKey2048, Error>;
    pub fn rsa_2048_transport_import(&self, components: &RsaPrivateComponents2048<'_>, drbg: &mut Drbg) -> Result<RsaTransportKey2048, Error>;
    pub fn rsa_2048_recipient_key(&self, drbg: &mut Drbg, n: &[u8; 256], e: u64) -> Result<RsaRecipientKey2048, Error>;
}
impl RsaRecipientKey2048 {
    pub fn rsa_oaep_encrypt(&self, drbg: &mut Drbg, label: &[u8], keying_material: &[u8]) -> Result<[u8; 256], Error>;
}
impl RsaPrivateKey2048 {
    pub fn rsa_sign_pkcs1_v15(&self, drbg: &mut Drbg, hash: RsaHash, message: &[u8]) -> Result<[u8; 256], Error>;
    pub fn rsa_sign_pss(&self, drbg: &mut Drbg, hash: RsaHash, message: &[u8]) -> Result<[u8; 256], Error>;
    pub fn rsa_modulus(&self) -> Result<[u8; 256], Error>;
    pub fn rsa_public_exponent(&self) -> Result<u64, Error>;
}
impl RsaTransportKey2048 {
    pub fn rsa_oaep_decrypt(&self, drbg: &mut Drbg, label: &[u8], ciphertext: &[u8; 256]) -> Result<Plaintext, Error>;
    pub fn rsa_modulus(&self) -> Result<[u8; 256], Error>;
    pub fn rsa_public_exponent(&self) -> Result<u64, Error>;
}
```

- Each wrapper calls the C function of the same service, choosing by `hash` among the functions that carry it in their names. The key types own a handle and free it when dropped. `Plaintext` is the self-wiping buffer of `oxicrypt/src/secret.rs`.
- Code 22 from verification is `Error::SignatureInvalid`, and for RSA it means only a signature that does not verify. An invalid key or a signature not below `n` is `Error::InvalidInput`. `RsaPrivateComponents2048` of this crate has the fields of the type of that name in `oxicrypt-rsa`.
- The deprecated C functions have no wrapper (Rulings).

## States and transitions

**The module.** RSA adds no module state. Three events of this family move the module to its error state, which is terminal: a failed known-answer test at power-up, from the self-test state, and from operational a failed pairwise consistency test in key generation or import, and a failed result check in a private-key operation. A refusal, a mismatch, an invalid key, a key that fails validation at import and an exhausted prime search leave the module operational.

**A key.** A key exists from the return of `generate` or `import` until it is dropped. It never changes: every operation reads it. A key that failed validation or its pairwise test was never returned, and its values are wiped.

| From | Event | To |
|---|---|---|
| no key | `generate` or `import` succeeds | key held by the caller |
| no key | validation fails at import, or a search reaches its limit | no key, module operational |
| no key | the pairwise consistency test fails | no key, module in its error state |
| key held | sign, decrypt or an accessor returns, with any result but a failed result check | key held, unchanged |
| key held | a result check fails | key held, module in its error state, every later call refused |
| key held | drop, or the C free function | every private value wiped, allocation wiped and released in C |

**A C handle** is valid from the constructor's `Ok = 0` until its free function. Free with NULL does nothing. A handle of another kind given to a free function is left alone. A handle whose module has entered its error state is still freed and wiped by its free function.

## Failure paths

Rows are in the order one function makes its checks. Two rows that name different functions are not ordered against each other, and Interfaces gives each function's own order. "Outputs" are the caller's buffers in C and the returned value in Rust. In C no output is written unless the function returns `Ok = 0`.

| Condition | Functions | Rust | C | Module after |
|---|---|---|---|---|
| A required pointer is NULL | all C | n/a | `NullPointer = 10` | unchanged |
| A length above `SIZE_MAX / 2`, a range past the end of the address space, an optional pointer that is NULL with a non-zero length, or an output or handle that overlaps another range | all C | n/a | `InvalidInput = 5` | unchanged |
| The module is not operational | all | `NotOperational` | `1` | unchanged |
| The profile refuses the service | all services | `AlgorithmRestricted` | `6` | operational |
| A retired function is called | `oxi_rsa_<bits>_oaep_decrypt_sha256`, `oxi_rsa_<bits>_sign_pkcs1_v15_sha256` | n/a | `6` | operational |
| The profile refuses the DRBG | C functions that draw | n/a | `6` | operational |
| A DRBG handle inherited from another process | C functions that draw | n/a | `5` | operational |
| A DRBG handle in use | C functions that draw | `Rbg(Busy)` | `Busy = 32` | operational |
| A key handle of another kind, purpose or size | C functions that take a key | n/a | `5` | operational |
| Memory for a handle or a staging buffer cannot be had | C constructors and functions that stage | n/a | `Internal = 255` | operational |
| `e` other than 65537 | the deprecated C key generation | n/a | `5` | operational |
| Keying material longer than 190, 318 or 446 bytes | OAEP encryption | `InvalidInput` | `5` | operational |
| `out_max_len` below 190, 318 or 446 | OAEP decryption in C | n/a | `5` | operational |
| A step of key-pair validation printed before the primality tests fails | import | `InvalidInput` | `5` | operational |
| Public key fails its checks: `e` even or at most 2^16, `n` even, top bit of `n` clear | verification, the recipient-key constructor, the deprecated C encryption | `SignatureError::Module(InvalidInput)`, `InvalidInput` | `5` | operational |
| Signature as an integer not below `n` | verification | `SignatureError::Module(InvalidInput)` | `5` | operational |
| Message or label longer than the hash accepts | every function that hashes | `InvalidInput` | `5` | operational |
| Ciphertext as an integer at most 1 or at least `n − 1` | OAEP decryption | `InvalidInput` | `5` | operational |
| The DRBG is weaker than the key size requires | generation, import, signing, decryption, the recipient-key constructor, OAEP encryption | `RbgTooWeak` | `RbgTooWeak = 31` | operational |
| The DRBG is not instantiated | the same | `Rbg(Uninstantiated)` | `Uninstantiated = 8` | operational |
| The entropy source fails during a draw | the same | `Rbg(EntropyUnavailable)` | `EntropyUnavailable = 33` | error state |
| The seed path lock is not obtained | the same | `Rbg(Busy)` | `32` | operational |
| The enhanced Miller-Rabin test answers probably prime after 25 iterations or composite with a factor, or the modulus has a small factor | the recipient-key constructor, the deprecated C encryption | `InvalidInput` | `5` | operational |
| 100 draws of a blinding value are each out of range or without an inverse | signing, OAEP decryption, generation, import | `Rbg(OutputRejected)` | `RbgOutputRejected = 35` | operational |
| The encoded message is not in 1 < m < n − 1 | OAEP encryption | `InvalidInput` | `5` | operational |
| A prime search reaches its limit | generation | `Rbg(OutputRejected)` | `RbgOutputRejected = 35` | operational |
| A primality test of key-pair validation, or a step printed after it, fails | import | `InvalidInput` | `5` | operational |
| The pairwise consistency test fails | generation, import | `ConditionalTestFailed` | `ConditionalTestFailed = 3` | error state |
| The result check fails | signing, OAEP decryption | `ConditionalTestFailed` | `3` | error state |
| Any check of the OAEP decoding fails | OAEP decryption | `InvalidInput` | `5` | operational |
| The module fails between the work and the release | all | `NotOperational`; the result is wiped | `1`; outputs untouched or zeroed | error state |
| The signature does not verify | verification | `SignatureError::Mismatch` | `TagMismatch = 22` | operational |

- On every row a function wipes what it computed before it returns, and a constructor returns no key and leaves `*out` unchanged.
- A decoding failure and an out-of-range ciphertext return the same code. The time of a decryption does not depend on which decoding check failed.
- A power-up known-answer test that fails returns `Error::SelfTestFailed` with the entry's name from initialization, as `prd/module.md` provides.

## Numbers

| Quantity | 2048 | 3072 | 4096 |
|---|---|---|---|
| Modulus, signature and ciphertext, bytes | 256 | 384 | 512 |
| Each prime and each of `dP`, `dQ`, `qInv`, bytes | 128 | 192 | 256 |
| Security strength of the modulus, bits (SP 800-56B Rev. 2 Table 2), and of key transport | 112 | 128 | 152 |
| Security strength of a signature with SHA-256, bits: the lesser of the modulus and the hash | 112 | 128 | 128 |
| Security strength of a signature with SHA-384 or SHA-512, bits | 112 | 128 | 152 |
| DRBG strength required, bits | 112 | 128 | 192 |
| Miller-Rabin rounds on a generated candidate | 25 | 25 | 25 |
| Miller-Rabin rounds on an imported prime | 56 | 64 | 76 |
| Limit of iterations of the enhanced Miller-Rabin test on a recipient's modulus | 25 | 25 | 25 |
| Candidates counted for `p` before the search stops | 10,240 | 15,360 | 20,480 |
| Candidates counted for `q` before the search stops | 20,480 | 30,720 | 40,960 |
| Longest keying material under OAEP, bytes | 190 | 318 | 446 |
| `emBits` for PSS | 2047 | 3071 | 4095 |

| Quantity | Value |
|---|---|
| Public exponent of a generated key | 65537 |
| Public exponent of an imported key, a verifier's key and a recipient's key | odd, above 2^16, below 2^64 |
| Blinding value | one per private operation, uniform among the invertible integers from 2 to `n − 2`, from the caller's DRBG |
| Draws for one blinding value before `Rbg(OutputRejected)` | 100 |
| Hashes for signatures | SHA-256, SHA-384, SHA-512 |
| PSS salt, bytes | 32, 48 or 64: the length of the hash |
| OAEP hash, MGF1 hash and seed | SHA-256, SHA-256, 32 bytes |
| Longest message | 2^61 − 1 bytes with SHA-256, 2^64 − 1 with SHA-384 and SHA-512 |
| Services | 4 schemes and operations × 3 sizes × 3 hashes = 36 for signatures, and 3 each for signing-key generation, signing-key import, transport-key generation, transport-key import and OAEP: 51 |
| Services CNSA 1.0 and Migration admit | 12: at 3072 and 4096, signing-key generation, signing-key import and the four SHA-384 signature services |
| Services CNSA 2.0 admits | 0 |
| Power-up known-answer tests | 12 |
| C functions declared | 93: the 30 of earlier ABI numbers and 21 added at each size, appended to `abi/v4.txt` |
| `OXI_ABI_VERSION` | 4 |

## Platform behaviour relied on

| Behaviour | Confirmed by |
|---|---|
| A wipe through `oxicrypt_zeroize` is not removed by the compiler | `prd/module.md`, and the tests of `oxicrypt-zeroize` |
| Moving a value of a type that wipes on drop can leave a copy the wipe does not reach | stated limit of `oxicrypt/src/secret.rs`; inside the module, secrets are built in place and passed by reference, except a value a function hands to its caller (a key object, decrypted keying material), which is copied into the answer, and the value it was copied from is wiped when it drops |
| `core::hint::black_box` asks the compiler to add no branch and guarantees none | `prd/module.md`; the timing tool measures the private operation and the OAEP decoding on each release target |
| The compiler does not turn a masked selection into a branch on the secret it selects by | not guaranteed by the language; the timing tool's targets for each width, with moduli whose primes are at least three quarters of the word range, on each release target |
| The allocator returns NULL when memory cannot be had | `prd/aes.md`, the handle constructor |

## Parity with the existing surface

Columns: **1** pointer, length and overlap checks. **2** the order of checks of `prd/drbg.md`. **3** the approved-service gate first. **4** the checks on a key the caller gives. **5** the result of a private-key operation checked with the public key. **6** the final state check. **7** output wiped or untouched on failure. **8** intermediates wiped. **9** no secret returned or passed by value. **10** reached from outside the crate only through the gate, or only under `testing-interfaces`. **11** errors documented in the order they are checked. **12** a counterpart in the `oxicrypt` crate. Columns 1, 2 and 12 apply to C functions. A function with several forms is named once: the 2048-bit form in `lib.rs`, the form in `rsa_wide_impl.rs` behind the 3072 and 4096 modules, and the 3072 and 4096 names of `rsa_3072_4096_stub.rs`.

Every row is in scope but the two of the test seams of the module `seam`. A row with an N is brought into line by the build its criterion names, which for many rows means the function leaves the public surface.

The rows from `pkcs1_v15_verify_2048` to the end of the table are the functions this document adds. Each makes every check that applies to it. Above them, column 1 is N for a C function that does not refuse a fixed-size range that passes the end of the address space, or an overlap, and column 8 is N for the free functions because the allocation is released without being wiped whole.

| Function | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 | Disposition |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `rsa_pkcs1_v15_verify_2048_sha256`, `rsa_pss_verify_2048_sha256`, `pkcs1_v15_verify`, `pss_verify`, `pkcs1_v15_verify_3072`, `pss_verify_3072`, `pkcs1_v15_verify_4096`, `pss_verify_4096` | n/a | n/a | Y | N | n/a | N | n/a | n/a | n/a | Y | N | n/a | in scope |
| `rsa_oaep_encrypt_2048_sha256`, `oaep_encrypt`, `oaep_encrypt_3072`, `oaep_encrypt_4096` | n/a | n/a | Y | N | n/a | N | n/a | N | Y | Y | Y | n/a | in scope |
| `from_components`, `from_components_crt` | n/a | n/a | Y | N | n/a | N | n/a | N | N | Y | Y | n/a | in scope |
| `generate`, `generate_3072`, `generate_4096` | n/a | n/a | Y | N | Y | Y | n/a | N | N | Y | N | n/a | in scope |
| `sign_pkcs1_v15_sha256`, `sign_pss_sha256`, `sign_pss_sha256_with_salt` | n/a | n/a | Y | n/a | N | N | n/a | N | Y | Y | N | n/a | in scope |
| `decrypt_oaep_sha256` | n/a | n/a | Y | n/a | N | N | Y | N | Y | Y | N | n/a | in scope |
| `pkcs1_v15_sign_3072`, `pss_sign_3072`, `pkcs1_v15_sign_4096`, `pss_sign_4096` | n/a | n/a | Y | N | N | N | n/a | N | Y | Y | Y | n/a | in scope |
| `modulus_bytes`, `public_exponent` | n/a | n/a | n/a | n/a | n/a | N | n/a | n/a | n/a | N | Y | n/a | in scope |
| `rsa_pkcs1_v15_verify_2048_sha256_internal`, `rsa_pss_verify_2048_sha256_internal`, `pkcs1_v15_verify_internal`, `pss_verify_internal` | n/a | n/a | n/a | N | n/a | N | n/a | n/a | n/a | N | Y | n/a | in scope |
| `rsa_pkcs1_v15_sign_2048_sha256_internal`, `rsa_pss_sign_2048_sha256_internal`, `pkcs1_v15_sign_internal`, `pss_sign_internal` | n/a | n/a | n/a | N | N | N | n/a | N | Y | N | N | n/a | in scope |
| `rsa_pkcs1_v15_sign_2048_sha256_crt_internal`, `rsa_pss_sign_2048_sha256_crt_internal`, `pkcs1_v15_sign_crt_internal`, `pss_sign_crt_internal` | n/a | n/a | n/a | N | Y | N | n/a | N | Y | N | N | n/a | in scope |
| `rsa_oaep_encrypt_2048_sha256_internal`, `oaep_encrypt_internal` | n/a | n/a | n/a | N | n/a | N | n/a | N | Y | N | N | n/a | in scope |
| `rsa_decryption_primitive_2048_internal`, `rsa_signature_primitive_2048_internal` | n/a | n/a | n/a | N | N | N | n/a | N | N | N | N | n/a | in scope |
| `rsa_decryption_primitive_2048_crt_internal`, `rsa_signature_primitive_2048_crt_internal` | n/a | n/a | n/a | N | Y | N | n/a | N | N | N | N | n/a | in scope |
| `rsa_oaep_decrypt_2048_sha256_nocrt_internal`, `oaep_decrypt_nocrt_internal` | n/a | n/a | n/a | N | N | N | Y | N | Y | N | N | n/a | in scope |
| `rsa_oaep_decrypt_2048_sha256_crt_internal`, `oaep_decrypt_crt_internal` | n/a | n/a | n/a | N | Y | N | Y | N | Y | N | N | n/a | in scope |
| `pairwise_consistency_test_2048_internal`, `pairwise_consistency_test_internal` | n/a | n/a | n/a | N | Y | N | n/a | N | Y | N | Y | n/a | in scope |
| `self_test` | n/a | n/a | n/a | n/a | N | N | n/a | n/a | n/a | N | N | n/a | in scope |
| `generate_2048_internal`, `generate_3072_internal`, `generate_4096_internal` | n/a | n/a | n/a | N | N | N | n/a | N | N | N | N | n/a | in scope |
| `corrupt_next_pk`, `disarm` | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | out of scope: test seam, compiled only for the crate's own tests and under `fault-injection` |
| `fail_after_verification`, `preset_message_len`, `fail_self_test` | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | out of scope: test seam, compiled only for the crate's own tests and under `fault-injection` |
| `mgf1_sha256` | n/a | n/a | n/a | n/a | n/a | N | N | N | Y | N | Y | n/a | in scope |
| `emsa_pss_encode`, `emsa_pss_encode_n`, `emsa_pss_verify`, `emsa_pss_verify_n` | n/a | n/a | n/a | n/a | n/a | N | Y | n/a | Y | N | Y | n/a | in scope |
| `encode_sha256`, `ct_eq` (`pkcs1_v15.rs`) | n/a | n/a | n/a | n/a | n/a | n/a | Y | n/a | Y | N | n/a | n/a | in scope: `ct_eq` is removed by TLS build 2 |
| `emsa_oaep_encode`, `emsa_oaep_encode_n`, `emsa_oaep_decode`, `emsa_oaep_decode_n` | n/a | n/a | n/a | n/a | n/a | N | Y | N | Y | N | Y | n/a | in scope |
| `is_zero`, `is_one`, `is_odd`, `ct_lt`, `ct_eq` (the integer types) | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | Y | N | n/a | n/a | in scope |
| `from_be_bytes`, `to_be_bytes`, `adding`, `subtracting`, `ct_sub_if_ge`, `conditional_select`, `nibble`, `shr1`, `rem_u64`, `widening_mul`, `adding_u64`, `subtracting_u64`, `zero_extend`, `zero_extend_to_4096`, `modinv_odd` | n/a | n/a | n/a | n/a | n/a | n/a | n/a | N | N | N | n/a | n/a | in scope |
| `new`, `mont_mul`, `to_mont`, `from_mont`, `pow_public_u64`, `pow_public_u1024`, `pow_public_u1536`, `pow_public_u2048`, `pow_secret` (the Montgomery contexts) | n/a | n/a | n/a | n/a | n/a | n/a | n/a | N | N | N | n/a | n/a | in scope |
| `oxi_rsa_pkcs1_v15_verify_2048_sha256`, `oxi_rsa_pss_verify_2048_sha256`, `oxi_rsa_pkcs1_v15_verify_3072_sha256`, `oxi_rsa_pss_verify_3072_sha256`, `oxi_rsa_pkcs1_v15_verify_4096_sha256`, `oxi_rsa_pss_verify_4096_sha256` | Y | Y | Y | Y | n/a | Y | n/a | n/a | n/a | Y | Y | Y | in scope |
| `oxi_rsa_2048_private_key_new_generate`, `oxi_rsa_3072_private_key_new_generate`, `oxi_rsa_4096_private_key_new_generate` | N | N | Y | N | Y | N | Y | N | N | Y | Y | N | in scope: no wrapper, the `_rbg` form has one |
| `oxi_rsa_2048_private_key_free`, `oxi_rsa_3072_private_key_free`, `oxi_rsa_4096_private_key_free` | Y | n/a | n/a | n/a | n/a | n/a | n/a | N | n/a | n/a | Y | N | in scope |
| `oxi_rsa_2048_modulus`, `oxi_rsa_3072_modulus`, `oxi_rsa_4096_modulus` | N | N | n/a | n/a | n/a | Y | Y | n/a | n/a | N | Y | N | in scope |
| `oxi_rsa_2048_public_exponent`, `oxi_rsa_3072_public_exponent`, `oxi_rsa_4096_public_exponent` | N | N | n/a | n/a | n/a | N | Y | n/a | n/a | N | Y | N | in scope |
| `oxi_rsa_2048_sign_pkcs1_v15_sha256`, `oxi_rsa_3072_sign_pkcs1_v15_sha256`, `oxi_rsa_4096_sign_pkcs1_v15_sha256` | N | N | Y | n/a | Y | Y | Y | N | Y | Y | N | N | in scope: retired, refuses until ABI 5, no wrapper |
| `oxi_rsa_2048_sign_pss_sha256` | N | N | Y | n/a | N | Y | Y | N | Y | Y | N | N | in scope: no wrapper, the `_rbg` form has one |
| `oxi_rsa_3072_sign_pss_sha256`, `oxi_rsa_4096_sign_pss_sha256` | N | N | Y | n/a | Y | Y | Y | N | Y | Y | N | N | in scope: no wrapper, the `_rbg` form has one |
| `oxi_rsa_2048_oaep_encrypt_sha256`, `oxi_rsa_3072_oaep_encrypt_sha256`, `oxi_rsa_4096_oaep_encrypt_sha256` | N | N | Y | N | n/a | Y | Y | N | Y | Y | N | N | in scope: no wrapper, the `_rbg` form has one |
| `oxi_rsa_2048_oaep_decrypt_sha256`, `oxi_rsa_3072_oaep_decrypt_sha256`, `oxi_rsa_4096_oaep_decrypt_sha256` | N | N | Y | n/a | Y | Y | Y | N | Y | Y | N | N | in scope: retired, refuses until ABI 5, no wrapper |
| `pkcs1_v15_verify_2048`, `pss_verify_2048` and the 3072 and 4096 forms | n/a | n/a | Y | Y | n/a | Y | n/a | n/a | n/a | Y | Y | n/a | in scope |
| `RsaSigningKey2048::generate`, `RsaSigningKey2048::import`, `RsaKeyTransportKey2048::generate`, `RsaKeyTransportKey2048::import` and the 3072 and 4096 forms | n/a | n/a | Y | Y | Y | Y | Y | Y | Y | Y | Y | n/a | in scope |
| `sign_pkcs1_v15`, `sign_pss` | n/a | n/a | Y | n/a | Y | Y | Y | Y | Y | Y | Y | n/a | in scope |
| `decrypt_oaep` | n/a | n/a | Y | n/a | Y | Y | Y | Y | Y | Y | Y | n/a | in scope |
| `RsaRecipientKey2048::new`, `encrypt_oaep` and the 3072 and 4096 forms | n/a | n/a | Y | Y | n/a | Y | Y | Y | Y | Y | Y | n/a | in scope |
| `modulus`, `public_exponent` on both key types | n/a | n/a | n/a | n/a | n/a | Y | n/a | n/a | n/a | Y | Y | n/a | in scope |
| The testing interfaces of Interfaces, but the six `_internal` verification functions of the next row | n/a | n/a | n/a | n/a | n/a | Y | Y | Y | n/a | Y | Y | n/a | in scope |
| `pkcs1_v15_verify_2048_internal`, `pkcs1_v15_verify_3072_internal`, `pkcs1_v15_verify_4096_internal`, `pss_verify_2048_internal`, `pss_verify_3072_internal`, `pss_verify_4096_internal` | n/a | n/a | n/a | Y | n/a | Y | n/a | n/a | n/a | Y | Y | n/a | in scope |
| The `rsa_*` wrappers of `oxicrypt/src/ops.rs` | n/a | n/a | Y | Y | Y | Y | Y | Y | Y | Y | Y | n/a | in scope |
| `rsa_pkcs1_v15_verify_2048`, `rsa_pkcs1_v15_verify_3072`, `rsa_pkcs1_v15_verify_4096`, `rsa_pss_verify_2048`, `rsa_pss_verify_3072`, `rsa_pss_verify_4096` | n/a | n/a | Y | Y | n/a | Y | n/a | n/a | n/a | Y | Y | n/a | in scope |
| `oxi_rsa_pkcs1_v15_verify_<bits>_sha384`, `_sha512`, `oxi_rsa_pss_verify_<bits>_sha384`, `_sha512` | Y | Y | Y | Y | n/a | Y | n/a | n/a | n/a | Y | Y | Y | in scope |
| `oxi_rsa_pkcs1_v15_verify_2048_sha384`, `oxi_rsa_pkcs1_v15_verify_2048_sha512`, `oxi_rsa_pkcs1_v15_verify_3072_sha384`, `oxi_rsa_pkcs1_v15_verify_3072_sha512`, `oxi_rsa_pkcs1_v15_verify_4096_sha384`, `oxi_rsa_pkcs1_v15_verify_4096_sha512` | Y | Y | Y | Y | n/a | Y | n/a | n/a | n/a | Y | Y | Y | in scope |
| `oxi_rsa_pss_verify_2048_sha384`, `oxi_rsa_pss_verify_2048_sha512`, `oxi_rsa_pss_verify_3072_sha384`, `oxi_rsa_pss_verify_3072_sha512`, `oxi_rsa_pss_verify_4096_sha384`, `oxi_rsa_pss_verify_4096_sha512` | Y | Y | Y | Y | n/a | Y | n/a | n/a | n/a | Y | Y | Y | in scope |
| `oxi_rsa_<bits>_private_key_new_generate_rbg`, `oxi_rsa_<bits>_private_key_new_import_rbg`, `oxi_rsa_<bits>_transport_key_new_generate_rbg`, `oxi_rsa_<bits>_transport_key_new_import_rbg` | Y | Y | Y | Y | Y | Y | Y | Y | Y | Y | Y | Y | in scope |
| `oxi_rsa_<bits>_sign_pkcs1_v15_sha256_rbg`, `_sha384_rbg`, `_sha512_rbg`, `oxi_rsa_<bits>_sign_pss_sha256_rbg`, `_sha384_rbg`, `_sha512_rbg` | Y | Y | Y | n/a | Y | Y | Y | Y | Y | Y | Y | Y | in scope |
| `oxi_rsa_<bits>_recipient_key_new_rbg`, `oxi_rsa_<bits>_recipient_key_oaep_encrypt_sha256_rbg` | Y | Y | Y | Y | n/a | Y | Y | Y | Y | Y | Y | Y | in scope |
| `oxi_rsa_<bits>_recipient_key_free` | Y | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | Y | Y | in scope |
| `oxi_rsa_<bits>_transport_key_oaep_decrypt_sha256_rbg` | Y | Y | Y | n/a | Y | Y | Y | Y | Y | Y | Y | Y | in scope |
| `oxi_rsa_<bits>_transport_key_modulus`, `oxi_rsa_<bits>_transport_key_public_exponent` | Y | Y | n/a | n/a | n/a | Y | Y | n/a | n/a | Y | Y | Y | in scope |
| `oxi_rsa_<bits>_transport_key_free` | Y | n/a | n/a | n/a | n/a | n/a | n/a | Y | n/a | n/a | Y | Y | in scope |

## Memory safety and verification

| Check | Target | What it shows | Disposition |
|---|---|---|---|
| `SAFETY` comments | `crates/oxicrypt-ffi/src/rsa.rs`, the `oxi_rsa_*` functions of `lib.rs`, the `rsa_*` wrappers of `oxicrypt/src/ops.rs`; `oxicrypt-rsa` holds no `unsafe` | every unsafe block states why its contract holds, and `clippy::undocumented_unsafe_blocks` reports none | in scope |
| Kani | the pointer, length and overlap checks of every function of `rsa.rs` and of the verification functions of `lib.rs`, those of verification through `signed_message_ranges`; the writes of `write_all`; the handle check of the nine handle types, a signing key, a key-transport key and a recipient's key at each size | the checks accept no range outside the stated ones, for any pointer and any length up to `SIZE_MAX`; `write_all` writes only the bytes it is given, for three buffers of up to 16 bytes each; a handle of another kind or another size is refused | in scope |
| Fuzzing | `crates/oxicrypt-ffi/fuzz/fuzz_targets/rsa_handles.rs` (added by this feature), over every `oxi_rsa_*` function, with arbitrary keys, signatures and ciphertexts | no crash, no out-of-bounds access, every return a documented code, and no input that makes verification or decryption return a code outside its contract | in scope |
| Miri | the unit tests of `oxicrypt-rsa` for the encodings, for verification, and for one fixed key of each size and purpose through signing, decryption and drop; the `rsa` test module of `oxicrypt-ffi`; not key generation, whose run time under Miri is out of reach, and not the verification tests that `scripts/run-miri.sh` leaves out, because they end in the error state or because they cost too much under Miri. A verification test that runs makes fewer calls under Miri where its body says so, for the same cost | no undefined behaviour on the paths the tests run, the drop-and-wipe of every key type and arithmetic type included | in scope |

## Comments

Every source file a build of this document touches meets the **Comments** rules of `AGENTS.md` when that build lands, over the whole file and not only its changed lines. A comment that is none of the kinds those rules list is removed. A comment that claims a property is backed by a test that fails without it, says that the property is unproven, or is removed.

## Security Policy

Each statement names the clause it answers.

- **Key transport as a service.** The key-transport table has RSA rows that read KTS-IFC, scheme KTS-OAEP-basic of SP 800-56B Rev. 2, with SHA-256 and MGF1 over SHA-256, at 2048, 3072 and 4096 bits, CAVP-tested, with both the sender's and the receiver's operation and no key confirmation (IG D.G). In the table of security function implementations these rows have the types the CMVP's guidance gives for this case, AsymmetricKeyPair-Encap and AsymmetricKeyPair-Decap, and no type that contains "KTS". KTS-IFC there is the name of the tested algorithm. The policy says, in the words of the CMVP's guidance: "The module does not establish SSPs using an approved key transport scheme (KTS). However, it does offer approved authenticated algorithms that can be used by an external operator/application as part of an approved KTS." The paragraph on AS09.10 names RSA-OAEP among what the module offers to a caller, and not as a method the module establishes SSPs with (IG D.A).
- **Key generation for key transport** is named by its SP 800-56B Rev. 2 §6.3 method, and the policy says that the module's generator serves both purposes with the public exponent 65537 (IG D.G).
- **Assurances.** The policy says how each is obtained: validity of the module's own key pair by generation or by key-pair validation at import, validity of a recipient's public key by partial public-key validation when the recipient-key object is built, and that the module obtains each assurance itself whenever it has the inputs (IG D.G, IG D.F Additional Comment 5). Assurance that a recipient possesses its private key is the caller's to obtain.
- **Strengths.** 112 bits for 2048, 128 for 3072 and 152 for 4096 for the modulus and for key transport (SP 800-56B Rev. 2 Table 2), and for each signature the lesser of the modulus figure and the strength of its hash (FIPS 186-5 §5.1), so 128 for a 4096-bit signature with SHA-256, in the security-function and SSP tables, without the caveat of IG D.B, because the module claims no key transport. The policy says that 112-bit strength is acceptable for new protection through 2030 (SP 800-57 Part 1).
- **What OAEP is approved for.** Keying material. A caller who encrypts other data with it is outside the approved use (IG 2.4.C).
- **One key, one purpose.** A signing key signs and a key-transport key decrypts, the module enforces it by type, and the purpose is fixed at generation or import (FIPS 186-5 §5.1, SP 800-56B Rev. 2 §6.1).
- **Service rows** exist for each combination of scheme, operation, size and hash, for key generation and for import of each purpose at each size, and for OAEP encryption and decryption at each size (IG 2.4.C). The rows name the functions as this document names them, and no row cites a section FIPS 186-5 does not have.
- **PSS under a caller's salt, OAEP under a caller's seed and the two RSA primitives** are not services, and the primitives are not registered for algorithm testing. `oxicrypt-rsa` joins the list of crates whose `testing-interfaces` feature is excluded from the validated configuration. No component for RSASP1 or RSADP is claimed (IG 2.4.B).
- **The indicator** of each service of the family is its success return together with the module state. A verification that returns the mismatch code ran as an approved service and found the signature invalid (IG 2.4.C Additional Comment 5).
- **Key generation** is described as FIPS 186-5 Appendix A.1.3 with every one of its checks: `d` modulo the least common multiple and within its bounds, the distance between `p` and `q`, and the limits on the search (IG C.E). The policy has no sentence that the distance or the bounds are not checked.
- **Primality testing.** 25 rounds of the Miller-Rabin test on each generated prime at every size, which is the second option IG C.F strongly recommends, and the rounds used on imported primes with the error probability they give (IG C.F, SP 800-56B Rev. 2 §6.4.1).
- **How the random values are made.** Prime candidates, Miller-Rabin bases, PSS salts, OAEP seeds and blinding values come from the caller's instance of the module's DRBG, at the strength the size requires (IG D.H Additional Comment 2, ISO/IEC 19790 §7.9.2).
- **Import** has its rows, and the policy says that key-pair validation refuses an invalid key with the module operational, and that the pairwise consistency test after it is the module's own conditional test, whose failure enters the error state (IG 10.3.A Additional Comment 1, ISO/IEC 19790 §7.10.1).
- **The result check** is listed as a conditional test at every size, in signing and in decryption, with the error state on failure (ISO/IEC 19790 §7.10.1). The policy describes no signing path without it and no refusal for it that leaves the module operational.
- **Self-tests.** The table lists, for each size, the signing and verification known-answer tests with their scheme, hash and exponent, and the OAEP encryption and decryption known-answer tests, and says where each expected value comes from (IG 10.3.A, IG D.G).
- **CNSA 1.0.** The profile's rows admit RSA-3072 and RSA-4096 signatures with SHA-384, and key generation and import of signing keys at those sizes, and nothing else of the family.
- **SSP rows** for the signing key and the key-transport key at each size with their components, the module's public keys, a verifier's and a recipient's public key, prime candidates and the other intermediates of generation, the PSS salt, the OAEP seed, and transported keying material, with strength, generation, output method and related SSPs (SP 800-140B Rev. 1). A public key is a PSP.
- **Output of keying material.** Decrypted keying material is a CSP that is output in plaintext (IG 9.5.A).
- **Zeroization.** The list of temporaries names the values of this family and says that each is wiped on every exit. The duty is attributed to SP 800-56B Rev. 2, and AS09.32 is not cited as binding at Level 1 (ISO/IEC 19790 §7.9.7).
- **Mitigation of other attacks.** Section 12 lists what the module mitigates for RSA: faults in the private operation, by the result check, and the padding oracle of OAEP decoding, by one error and a decoding whose timing does not depend on which check failed. It lists timing analysis of the private operation, mitigated by base blinding with a fresh value from the caller's DRBG in every operation, and says that the private operation is also written without a branch or a memory access that depends on a secret, and that the claim is what the timing tool measures at each size (IG 12.A). The policy describes no recombination or reduction that branches on a secret.
- **Result codes.** The text for code 22 says what it means for RSA, and code 3 is said to cover a failed result check and a failed pairwise consistency test, with the error state.
- **The certificate path.** The policy tells the operator that verification checks the form of a public key and not that its modulus is a product of two primes. It tells the operator to obtain assurance that the key is valid, by a method of SP 800-89 §5.2, before verification, and to know which method was used. A certificate path supplies that assurance when a party the operator trusts has performed the partial validation of SP 800-89 §5.3.3 on the key, or has generated the key with trusted routines and checked the consistency of the pair.
- **The arithmetic** is described as private to its crate, with the 3072-bit items that DH-3072 uses named as the exception.

## This revision

This is the first requirements document for `oxicrypt-rsa`. Two builds deliver it. Each criterion in `ISA.md` names its build.

**TLS build 2** delivers verification, which TLS 1.2 and 1.3 need for certificates and handshake signatures:

- The two verification services at the three sizes with SHA-256, SHA-384 and SHA-512, with `RsaHash` and `SignatureError`, the public-key checks, the final state check, and hashing through the proof-token forms.
- The eighteen verification `Service` values and their place in the CNSA 1.0 and Migration lists.
- The six existing C verification functions brought to the order of checks and the codes of this document, the twelve `_sha384` and `_sha512` forms, and the `oxicrypt` wrappers for verification.
- A verification known-answer test at each size, the `testing-interfaces` feature with the two verification testing interfaces, and the ACVP signature-verification handler moved to them.
- `oxicrypt_module::ct_eq` in verification, and the removal of `ct_eq` from `pkcs1_v15.rs`, whose only callers were the verifications.
- The check on `e` is made by the public verification functions. `from_components` and `from_components_crt`, which verify through the same arithmetic in their pairwise test, keep their present rule for `e` until the RSA build replaces them.
- The existing entry of `KATS`, which signs and verifies at 2048 bits, stays as it is until the RSA build, and the `_internal` verification functions it calls stay with it, outside `testing-interfaces`. The three verification entries are added beside it.

**The RSA build**, which follows it, delivers everything else: both key types, generation, import, signing, key transport, blinding, the result check, the remaining known-answer tests, the private arithmetic and its constant-time form, the remaining C functions and wrappers, and the removal of what the parity table marks.

**What a Rust caller sees change.**

- TLS build 2: `rsa_pkcs1_v15_verify_2048_sha256` and the other verification functions of its form, the four verification functions of `rsa_3072_4096_stub.rs` included, are replaced by `pkcs1_v15_verify_<bits>` and `pss_verify_<bits>`, which take the hash and return `SignatureError`. A signature that does not verify was `Error::InvalidInput` and becomes `SignatureError::Mismatch`. A key with an even `e`, or an `e` of at most 2^16, verified and is refused. The six verification `Service` names take a `Sha256` suffix and keep their values. Under CNSA 1.0 and Migration, verification with SHA-256 was admitted at 3072 and 4096 bits and is refused, and verification with SHA-384 is admitted. `pkcs1_v15::ct_eq`, which was public, is gone.
- The RSA build: `generate` takes no exponent and makes a key with 65537. Every signing and decryption function takes a generator, PKCS #1 v1.5 signing and OAEP decryption included, because every private operation is blinded. OAEP encryption is a method of `RsaRecipientKey<bits>`, which validates the recipient's key once, where it was a function that took `n` and `e`. Keying material may be empty. `RsaPrivateKey<bits>` is replaced by `RsaSigningKey<bits>` and `RsaKeyTransportKey<bits>`. `from_components` and `from_components_crt` are replaced by `import`, which takes all eight values and a generator and validates the key. `Clone` goes. `sign_pss_sha256_with_salt`, every `_internal` function, the key-material types, the modules of `rsa_3072_4096_stub.rs`, and the big-integer, Montgomery, encoding and prime-search modules leave the public surface. A failed result check was `InvalidInput` with the module operational and becomes `ConditionalTestFailed` with the module in its error state. An exhausted prime search was `InvalidInput` and becomes `Rbg(OutputRejected)`. `Service::RsaOaep3072`, `RsaOaep4096` and every RSA service that hashes with SHA-256 leave the CNSA 1.0 and Migration lists.

**What a C caller sees change.** `OXI_ABI_VERSION` stays 4. No declared function is removed and no line of `abi/v4.txt` is edited. New functions are appended.

- TLS build 2: verification returns `InvalidInput = 5` for a key that fails its checks and for a signature not below `n`, where every refusal returned `TagMismatch = 22`. A key with an even `e`, or an `e` of at most 2^16, returns `5`, where it was accepted. `22` means only a signature that does not verify. Under CNSA 1.0 and Migration the `_sha256` verification functions at 3072 and 4096 bits return `AlgorithmRestricted = 6`, where they verified.
- The RSA build: `oxi_rsa_<bits>_sign_pkcs1_v15_sha256` returns `AlgorithmRestricted = 6` on every call that passes its pointer and state checks, because it takes no DRBG for the blinding value: a program that signs with PKCS #1 v1.5 moves to the `_rbg` form. `oxi_rsa_<bits>_private_key_new_generate` returns `InvalidInput = 5` for an `e` other than 65537. `oxi_rsa_<bits>_oaep_encrypt_sha256` runs partial public-key validation on each call and returns `5` for a modulus that fails it. Key handles carry a header, so a handle of another kind is refused with `5`. A constructor returns `Internal = 255` where the process aborted for lack of memory. Functions that take a DRBG check the module state before the DRBG handle, and their other inputs before the DRBG's strength. `oxi_rsa_<bits>_oaep_decrypt_sha256` returns `AlgorithmRestricted = 6` on every call that passes its pointer and state checks: a program that decrypts moves to a key-transport key. A failed result check returns `ConditionalTestFailed = 3` where it returned `5`. Key generation returns `RbgOutputRejected = 35` for an exhausted search where it returned `5`. The functions that take `OxiHmacDrbgSha256` are deprecated in the header in favour of their `_rbg` forms.

**Documents that change with the builds.** `docs/api.md`, `docs/usage.md`, `README.md`, `docs/llm-api-manifest/llm-api.yaml`, `docs/cavp-mapping/rsa.md` and `kts-ifc.md`, the header comments of every RSA function, `docs/validation/validated-configuration.toml` for the new feature, `vendor/nist/MANIFEST.toml` for the provenance of each RSA vector file, the paragraph of `prd/module.md` on crates that compare with code of their own, and the `ROADMAP.md` entries for the RSA digest site and the ABI 5 cutover, which gains the functions this document deprecates. The Security Policy changes as its section says, in two steps. TLS build 2 delivers the statements that concern verification: the verification service rows, the profile marks on them, the indicator, the text of code 22, the verification known-answer tests, a verifier's public key and the certificate path. The RSA build delivers the rest.

## Rulings

**What the documents leave open**

- One document: the whole RSA crate is specified here. A TLS build delivers what a handshake uses and a later build delivers the rest, because a handshake needs verification long before anything else in the family.
- The TLS build: it is the last TLS build, and it also delivers the ECDH and ECDSA criteria of `prd/ecdh-ecdsa.md`. It writes no RSA code before this document is approved.
- Sizes: 2048, 3072 and 4096 bits all stay, for every service, because public certificate chains use 2048. SP 800-57 Part 1 ends the use of 112-bit strength for new protection after 2030, and the Security Policy says so.
- Hashes: PKCS #1 v1.5 and PSS signatures take SHA-256, SHA-384 or SHA-512 at every size, because certificate chains are signed with all three. Verification with all three is in the TLS build and signing in the build after it. Each combination of scheme, size and hash is tested by ACVP.
- CNSA 1.0: it admits RSA-3072 and RSA-4096 signature generation and verification with SHA-384, and key generation and import of signing keys at those sizes. It refuses every RSA service that hashes with SHA-256 or SHA-512, because CNSSP-15 names SHA-384 alone. Each combination of scheme, operation, size and hash is therefore a service of its own.
- OAEP: it stays, offered to a caller as the scheme KTS-OAEP-basic and tested as KTS-IFC at the three sizes, with no key transport claimed, in the build after the TLS build, because retiring it and adding it back after a certificate is issued would mean a new submission. It is not kept as a non-approved function, because IG 2.4.A does not let a non-approved algorithm share an approved key.
- OAEP's hash: SHA-256 for the label hash and for MGF1, and no other. CNSA 1.0 therefore refuses OAEP. OAEP with SHA-384 is an amendment to this document.
- One key, one purpose: signing keys and key-transport keys are different types in Rust and different handle types in C, the purpose is fixed at generation or import, and no interface turns one into the other. The alternative, one type with a rule for the operator in the Security Policy, leaves a "shall" of FIPS 186-5 and SP 800-56B to the caller.
- `OxiRsaPrivateKey2048` and its 3072 and 4096 forms: each is the handle of a signing key. `oxi_rsa_2048_oaep_decrypt_sha256` and its two forms, which decrypt with that handle, refuse with `AlgorithmRestricted = 6` until ABI 5 and do not decrypt, because a working one would make every signing key a key-transport key. A C program that calls one still links and gets the refusal at run time.
- The arithmetic: the big-integer and Montgomery types and every function on them are private to `oxicrypt-rsa`. The 3072-bit items that `oxicrypt-dh` computes with are the one exception, listed under **Interfaces**, until the review of DH decides whether DH moves beside the arithmetic or the arithmetic moves to a crate of its own.
- Import: a private key is imported in Chinese Remainder Theorem form only, and import runs the whole key-pair validation of SP 800-56B Rev. 2 and then a pairwise consistency test. A key that fails validation is the caller's input and is refused with `InvalidInput = 5`, with the module operational. A key that passed validation and then fails the pairwise test puts the module in the error state, because a failed conditional test is a self-test failure. Import from `(n, e, d)` alone does not exist, because validation needs the primes. The C import functions arrive in the build after the TLS build.
- Result checks: every private operation is followed by a result check, in signing and in decryption, at every size and in both schemes. A failed check puts the module in the error state and returns `ConditionalTestFailed = 3`, because every key the module holds passed validation or was generated by it, so a wrong result does not come from the caller. This is a conditional test of the module's own, which ISO/IEC 19790 §7.10.1 allows it to add.
- The split: the TLS build is verification, with both schemes, the three sizes, the three hashes, the public-key checks, the result codes, the final state check, the C functions and their Rust wrappers. The build after it is signing, key generation, import, OAEP, the arithmetic and the functions that take `OxiDrbg`.
- Verification codes: `InvalidInput` for an invalid key and for a signature whose integer is not below `n`, and `TagMismatch` for a signature that does not verify, after the final state check, because the first is an input that did not decode and the second is a comparison that ran. In Rust the mismatch is a variant of `SignatureError` and not of `oxicrypt_module::Error`.
- Public-key checks at verification: `e` is odd and above 2^16, and the modulus is odd and of the stated size. The composite, prime-power and small-factor tests of SP 800-89 are not run at verification, because a verifier in TLS has the key from a certificate path, and the Security Policy tells the operator when the path supplies that assurance: when a party the operator trusts has performed the partial validation of SP 800-89 §5.3.3 on the key, or has generated the key with trusted routines and checked the consistency of the pair (SP 800-89 §5.2).
- Public-key validation for encryption: partial public-key validation runs on the recipient's key before any encryption under it, because SP 800-56B requires assurance of the key's validity before keying material is sent under it, and the module cannot see where the key came from.
- Strict encodings: PKCS #1 v1.5 verification builds the one encoding RFC 8017 gives and compares, so a signature whose `DigestInfo` leaves out the NULL parameters is refused. PSS verification accepts only a salt as long as the hash output. Signatures in other forms cannot be verified, and that is accepted. If testing against real servers shows one, the form is an amendment to this document.
- Key generation: by the printed method of FIPS 186-5 Appendix A.1.3, with `d` computed modulo the least common multiple and held to its bounds, the minimum distance between `p` and `q`, the printed limits on the two search loops, and 25 rounds of the Miller-Rabin test on each prime, which is the second of the two options IG C.F strongly recommends. A search that reaches its limit returns `RbgOutputRejected = 35` with the module operational, as the sampler of `prd/ecdh-ecdsa.md` does.
- No function outside a service in the validated build: the functions whose names end in `_internal`, the two RSA primitives, the internal key generators, `RsaOwnedComponents<bits>`, PSS signing under a caller's salt and OAEP encryption under a caller's seed are testing interfaces. The signers that take a key as bytes do not exist. The module `rsa_3072_4096_stub` does not exist. Key types are not `Clone`.
- `corrupt_next_pk`, `disarm`, `fail_after_verification`, `preset_message_len`, `fail_self_test` (at merge): test seams, compiled only for the crate's own tests and under the `fault-injection` feature, and absent from a default build; they offer no service and take no part in the checks of this table.
- The strength of the generator in import, both signing schemes, decryption, the recipient-key constructor and OAEP encryption: the strength FIPS 186-5 requires for generating a key of the size is required for every draw made for a key of that size, because the documents state it for generation alone and a salt, a seed or a Miller-Rabin base drawn below the key's strength would be the weakest value in the operation.
- Empty keying material: OAEP accepts it in both directions, because SP 800-56B and RFC 8017 bound the keying material from above alone.
- Tests the module runs inside a service: the pairwise consistency test uses SHA-384 at every size and under every profile, because every profile that admits an RSA service admits SHA-384 and one test is one path to review. The known-answer tests use SHA-256, because power-up tests every algorithm the module holds under every profile.
- The enhanced Miller-Rabin test of partial public-key validation: a limit of 25 iterations, because the test must answer that the modulus is composite and not a power of a prime, it ends at the first such answer, a prime never gives it, and a higher limit only lowers the chance, at most 4^−25, of refusing a good key. An answer of probably prime at the limit, or of composite with a factor, is a failed validation, because SP 800-89 asks for the one answer.
- The two RSA primitives: no component is claimed and the ACVP harness registers neither mode, because the module offers neither as a service. The private operation has entry points for tests under `testing-interfaces`.
- The strength of a signature: the lesser of the modulus figure of SP 800-56B Rev. 2 Table 2 and the collision strength of the hash, because FIPS 186-5 §5.1 prints that rule and SP 800-57 Part 1 has no 4096-bit row.
- One signing path: every signature at every size is computed through `p` and `q` and passes the result check. Signing with `d` directly does not exist.
- Self-tests at each size: each of the three sizes has a known-answer test for signing, on the path that signs, and one for verification, where the IG asks for one size, because each size is its own instance of the arithmetic. Each size also has a known-answer test for OAEP encryption and one for decryption, so that the self-tests do not rest on the relief IG D.G gives when signatures and key transport share their primitive code.
- The C interface: every function that draws random bits has a form that takes `OxiDrbg`. The forms that take a typed DRBG handle are deprecated and keep working until ABI 5. Checks follow the order of `prd/drbg.md`, handles follow `prd/aes.md`, and memory that cannot be had returns `Internal = 255`.
- Wipes: the arithmetic types are neither `Copy` nor `Clone`, print only their type name, and wipe on drop. Every local copy of a private value is destroyed on every exit, which SP 800-56B requires.
- The hash is an argument in Rust and part of the name in C: the Rust functions take `RsaHash`, one function for each scheme and size, and the C functions carry the hash in their names as the existing ones do, because a C caller has no enumeration to pass that the header's fixed lengths depend on.
- The public exponent: it is a `u64`, because the exponents in use are small and a wider one would put a variable-length integer in every call. A key whose exponent is 2^64 or more cannot be given to the module, and that is accepted.
- Blinding: every private operation is blinded, and the arithmetic is also written without a secret-dependent branch, because blinding does not make code constant-time and a measurement does not prove that it is. The claim is only what the timing tool measures at each size. No held document requires blinding.
- The source of the blinding value: the caller's DRBG, a fresh value for every operation, because every random value of the module comes from the caller's instance of its DRBG and a key that is never written after it is built can be used by any number of threads. PKCS #1 v1.5 signing and OAEP decryption therefore take a DRBG.
- The public exponent of a generated key: 65537 and no other, because one fixed prime exponent removes the cases in which the search for a prime depends on the exponent's factors. An imported key, a verifier's key and a recipient's key may have any odd exponent above 2^16 and below 2^64.
- Import: it has a service of its own for each key purpose, because a profile and the Security Policy name generation and import apart.
- A recipient's key: it is an object that passes partial public-key validation once when it is built, and encryption takes the object, because the validation costs a primality test and its result does not change between encryptions. Verification takes the modulus and the exponent on each call and makes the public-key checks alone.
- Deprecated C functions and the `oxicrypt` crate: none has a wrapper, because each has a successor that has one or is retired.

## Open risks

| # | Risk | Probe that settles it |
|---|---|---|
| R1 | No run has measured the private operation with a modulus whose primes are at least three quarters of the word range, at any size, and none has measured the 1536-bit, 3072-bit or 4096-bit arithmetic at all. Whether the Montgomery multiplication, the reductions and the recombination are free of secret-dependent timing is therefore unmeasured. | The timing tool's targets for each width with such moduli, on each release target, before the build that delivers signing claims the property. |
| R2 | Output of decrypted keying material in plaintext needs two independent internal actions (ISO/IEC 19790 §7.9.5), and the Security Policy does not yet say which actions the module takes for any service that outputs a key. | The policy statement for the whole module, which **Out of scope** names; a laboratory's reading of it. |
| R3 | The cost of 25 Miller-Rabin rounds on each prime, and of the rounds key-pair validation runs on imported primes, is unmeasured. The time of key generation at 4096 bits and of import at every size is not known. | The benches for key generation and import at each size, before and after, in the build that delivers them. |
| R4 | The tree holds no known answer for signing, verification or OAEP at 3072 or 4096 bits whose source is named and outside the module. | Obtain vectors from a named source for each, or compute each with a second implementation that is named in the vector manifest, before the build that adds the self-tests. |
| R5 | How ACVP answers are to be given for signature-verification vectors whose key the module refuses, and which key-generation and key-transport modes the harness registers, rest on the harness as written. | Read the harness registrations and its verdict mapping against `NIST.ACVP.draft-celi-acvp-rsa` and `NIST.ACVP.draft-hammett-acvp-kas-ifc`, before the TLS build changes the harness. |
| R7 | RSA key generation needs a vendor-affirmed key-generation claim for SP 800-133 Rev. 2 §4 (IG D.H, `NIST.CMVP.CKG-guidance-SP800-140Br1`). Whether one entry serves every key pair the module generates from DRBG output is open. | A laboratory's reading of that guidance. |
| R8 | Whether a laboratory counts the result check as a conditional self-test is open: the IG calls a fault-detection test "not well-defined". The module treats it as one and enters the error state. | A laboratory's reading; the stronger response is already the one specified. |
| R9 | A signature whose `DigestInfo` has no NULL parameters, a PSS signature with a salt of another length, and a key whose exponent is at or below 2^16 or at or above 2^64 cannot be verified. | Accepted by ruling; a TLS peer whose chain needs one fails the handshake, and testing against real servers decides whether to amend. |
| R10 | That the timing of a failed OAEP decoding does not show which check failed is unmeasured: the timing tool measures valid encodings only. | A timing target that compares decodings failing at each check, on each release target, in the build that delivers OAEP. |
| R11 | CNSSP-15's 2016 edition was read for its algorithm table only, which admits RSA key establishment by SP 800-56B Rev. 1 at 3072 bits or more. Whether its body says anything further about RSA key transport or about hashes inside OAEP is unread. | Read the edition whole before the build that changes the CNSA 1.0 profile. |
| R12 | RSA-2048 provides 112 bits. SP 800-57 Part 1 ends that strength for new protection after 2030, and SP 800-131A has not yet set the date. | The revision of SP 800-131A that sets it; signing and encryption at 2048 bits are then refused by an amendment to this document. |
| R13 | The inverse of the blinding value modulo `n` handles a secret, and its constant-time form is unmeasured. | A timing target for the inverse at each size, with a leaky control, in the RSA build. |
| R14 | Blinding adds a draw, a public exponentiation and an inversion to every private operation. The cost is unmeasured. | The signing and decryption benches at each size, in the RSA build. |
## Out of scope

- The two independent internal actions for outputting a plaintext critical security parameter (IG 9.5.A), which decrypted keying material is. It concerns every service that outputs a key, and `prd/ecdh-ecdsa.md` and `prd/key-derivation-approved-services.md` leave it to the Security Policy for the same reason.
- OAEP with SHA-384 or SHA-512, signatures with any other hash, a PSS salt of another length, a `DigestInfo` without NULL parameters, and a public exponent of 2^64 or more (Rulings).
- RSA key agreement (KAS1, KAS2), key confirmation, and RSA-KEM-KWS, which SP 800-56B also defines. Nothing in the module's services uses them.
- Encryption with the padding of PKCS #1 v1.5, which TLS 1.2 key exchange with RSA uses and which is not approved for key transport.
- Moduli of any other size, and keys with more than two primes.
- A validated public-key object for verification, which would let a caller pay for the public-key checks once per key. A TLS handshake verifies one or two signatures under each key.
- DH-3072 and where its arithmetic lives, which the review of DH settles (Rulings).
- The connection of this family to a TLS library, and the parsing of certificates and of `SubjectPublicKeyInfo`, which are outside the module.
- Removal of the deprecated C functions, which is the ABI 5 cutover of `ROADMAP.md`.
