# The module offers ML-KEM and ML-DSA through key objects that it checks once, with hedged signing, streamed messages and every random value drawn inside it

Status: approved, with its acceptance criteria in `ISA.md`, by the merge of the pull request that adds this file.

## Terms

- **Parameter set.** One of ML-KEM-512, ML-KEM-768 and ML-KEM-1024 (FIPS 203), or one of ML-DSA-44, ML-DSA-65 and ML-DSA-87 (FIPS 204). Every type and function in this document exists once per parameter set. A name is written here for ML-KEM-512 or ML-DSA-44 and stands for the three.
- **Encapsulation key, decapsulation key.** The public and the private key of ML-KEM, `ek` and `dk` in FIPS 203.
- **Expanded key.** The private key in the byte encoding FIPS 203 and FIPS 204 give it: `dk` for ML-KEM, `sk` for ML-DSA.
- **Seed.** The random value a key pair is computed from: the 64 bytes `d‖z` for ML-KEM, the 32 bytes `ξ` for ML-DSA.
- **Key object.** A value that holds a key the module has already checked. In Rust it is a type that cannot be built any other way. In C it is a handle.
- **Static key, ephemeral key.** A static decapsulation key decapsulates any number of ciphertexts. An ephemeral decapsulation key decapsulates one and is destroyed by that call.
- **Import.** A service that builds a key object from a seed or an expanded key the caller supplies. The module makes no claim that it generated an imported key.
- **Pairwise test.** The pairwise consistency test of IG 10.3.A, run on a key pair before it leaves the function that made it.
- **Hedged signing.** ML-DSA signing in which the module draws the 32-byte value `rnd` from its random bit generator. Deterministic signing uses 32 zero bytes in its place.
- **Pure ML-DSA.** Signing of the message itself with a context string, as opposed to HashML-DSA, which signs a digest.
- **Message representative.** The 64-byte value μ of FIPS 204, SHAKE256 over the public-key hash `tr`, a two-byte prefix, the context string and the message.
- **Final state check.** A call of `oxicrypt_module::require_operational_for_output` in the public function, after the computation and before any key, secret, signature or verdict is returned. In C the functions that write the output, `write_all` and `write_out`, read the module's state again before they write.
- **Test entry point.** A function compiled only under the cargo feature `testing-interfaces`, which the validated configuration leaves off. It is no service.
- **Retired function.** A C function that stays declared until ABI 5, is marked deprecated in the header, computes nothing and returns `AlgorithmRestricted = 6` under every profile once its pointer and state checks pass.
- **Batched matrix expansion.** The ML-DSA code that fills four cells of the public matrix from four SHAKE128 streams at once, on a four-way Keccak permutation.

## Review scope

- `crates/oxicrypt-ml-kem`
- `crates/oxicrypt-ml-dsa`
- `crates/oxicrypt-ffi/src/lib.rs`: `oxi_ml_kem*`, `oxi_ml_dsa*`
- `crates/oxicrypt-ffi/src/pq.rs`
- `crates/oxicrypt-ffi/src/test_api.rs`: `*ml_kem*`, `*ml_dsa*`

Files that are not under review here change only as far as this document requires: `Sponge4::squeeze_4_checked` of `crates/oxicrypt-sha`, the `Service` names and profile lists of `crates/oxicrypt-module/src/lib.rs`, the declarations of `crates/oxicrypt-ffi/include/oxicrypt.h` and `oxicrypt/src/sys.rs`, the wrappers and types of `oxicrypt/src/ops.rs` and `oxicrypt/src/secret.rs`, the handlers of `acvp-harness`, the `oxi` commands, `tools/oxicrypt-integrity-sign`, `tools/ct-validation`, the benches, the checks of `tools/doc-guard` and `scripts/`, the documents named under Interfaces, and the parts of `prd/hash-and-hmac.md` and `prd/oxi-pq-and-how-tos.md` that "Other files that follow" names.

## Standards

| Design call | Document and clause | Verbatim quote | What it decides |
|---|---|---|---|
| Which IG section governs ML-KEM | `NIST.FIPS-140-3-IG` D.G | "This IG does not address SSP establishment mechanisms other than those used for key transport." | ML-KEM is reconciled against IG D.S and not D.G. |
| Self-tests D.S adds | `NIST.FIPS-140-3-IG` D.S | "The applicable self-tests for ML-KEM are specified in IG 10.3.A." | None beyond IG 10.3.A. |
| Encapsulation self-test | `NIST.FIPS-140-3-IG` 10.3.A | "if the module implements ML-KEM encapsulation, the module shall have a CAST for the ML-KEM encapsulation mechanism." | Encapsulation has a self-test of its own. |
| Decapsulation self-test | `NIST.FIPS-140-3-IG` 10.3.A | "if the module implements ML-KEM decapsulation, the module shall have a CAST for the ML-KEM decapsulation mechanism." | Decapsulation has a self-test of its own. |
| Paths of the decapsulation self-test | `NIST.FIPS-140-3-IG` 10.3.A, Note21 | "Note21: The ML-KEM decapsulation CASTs shall cover both the implicit rejection and (unnamed) non-rejection paths." | It decapsulates one valid ciphertext and one that is rejected. |
| ML-KEM key generation self-test | `NIST.FIPS-140-3-IG` 10.3.A | "if the module implements ML-KEM key generation, the module shall have an ML-KEM key generation CAST." | Key generation has a self-test of its own, from fixed `d` and `z`. |
| Verification self-test | `NIST.FIPS-140-3-IG` 10.3.A | "if the module implements digital signature verification, the module shall have an ML-DSA digital signature verification CAST." | Verification has a self-test of its own. |
| ML-DSA key generation self-test | `NIST.FIPS-140-3-IG` 10.3.A | "if the module implements ML-DSA key generation, the module shall have an ML-DSA key generation CAST." | Key generation has a self-test of its own, from a fixed seed. |
| Combined self-tests | `NIST.FIPS-140-3-IG` 10.3.B | "that specific self-test combination is approved (e.g., either explicitly within the standard itself or via subsequent guidance: such as the case of FIPS 204 ML-DSA SigGen + Internal KeyGen and FIPS 203 Decap + Internal KeyGen)" | The permission is not used. No self-test stands in for another. |
| Paths of the signing self-test | `NIST.FIPS-140-3-IG` 10.3.A, Note23 | "Note23: The ML-DSA digital signature generation CASTs should cover all applicable rejection sampling loop paths." | The signing self-test of each parameter set takes each applicable rejection at least once: three for ML-DSA-65 and ML-DSA-87, four for ML-DSA-44. |
| How many parameter sets a self-test runs | `NIST.FIPS-140-3-IG` 10.3.A | "The above CASTs shall be performed on at least one of the following parameter-sets" | One is the minimum. Each self-test runs all three (Rulings). |
| Parameters a self-test may use | `NIST.FIPS-140-3-IG` 10.3.A, GeneralNote5 | "CASTs shall be performed on algorithms and parameters (e.g., key sizes, curves, modes) that are used by an approved service" | Under each profile, every parameter set a service offers is among those tested. |
| A second implementation | `NIST.FIPS-140-3-IG` 10.3.A, GeneralNote1 | "each implementation of this algorithm shall be self-tested separately." | An added implementation of either algorithm has self-tests of its own. |
| The batched matrix expansion | `NIST.FIPS-140-3-IG` 10.3.A | "If the module contains several Keccak-p permutation implementations, a CAST shall be performed for more than one implementation of the FIPS 202 or SP 800-185 functions so that each permutation implementation is self-tested separately." | The four-way permutation's implementations are self-tested by `prd/hash-and-hmac.md`. The batched matrix expansion is a caller of that operation and the only path of its kind, so it is no second implementation of ML-DSA. |
| Which key pairs are tested | `NIST.FIPS-140-3-IG` 10.3.A | "Though not a CAST, a pairwise consistency test (PCT) shall be conducted for every generated public and private key pair for the applicable approved algorithm (per ISO/IEC 19790:2012 Section 7.10.3.3)." | Every generated key pair of both algorithms is tested. |
| When the pairwise test runs | `NIST.FIPS-140-3-IG` 10.3.A | "The PCT shall be performed either prior to the first exportation or prior to the first operational use for module generated keys." | It runs inside key generation, before the key object is returned, every time. Nothing records whether a key has been tested. |
| Form of the ML-KEM pairwise test | `NIST.FIPS-140-3-IG` 10.3.A | "The PCT passes if the two shared secret K values are equal." | Encapsulate with `ek`, decapsulate with `dk`, compare. |
| Pairwise test at import | `NIST.FIPS-140-3-IG` 10.3.A | "PCT is not required by AS10.35 when importing a key or key pair from outside of the module’s cryptographic boundary." | The tests the import services run are the module's own addition (Rulings). |
| A key pair computed again from its seed | `NIST.FIPS-140-3-IG` 10.3.A | "Subsequent generations of the key pair from the stored seed are considered a reconstitution of the key pair and a PCT is not required." | Seed import needs no test under this paragraph. It runs one (Rulings). |
| A failed pairwise test | `ISO.IEC.19790-2012` 7.10.1 | "If a cryptographic module fails a self-test, the module shall [10.07] enter an error state and shall [10.08] output an error indicator as specified in 7.3.3." | A failed pairwise test on a pair the module computed puts the module in its error state. |
| Where the ML-KEM key checks are | `NIST.FIPS-140-3-IG` D.S | "The module shall implement the encapsulation and decapsulation key checks specified in FIPS 203 Sections 7.2 and 7.3" | Both checks are in the module and are registered for algorithm testing. |
| Inputs of encapsulation and decapsulation | `NIST.FIPS.203` 3.3 | "Implementers shall ensure that ML-KEM.Encaps and ML-KEM.Decaps are only executed on inputs that have been checked, as described in Section 7." | No function encapsulates or decapsulates with bytes that have not passed the checks. |
| Encapsulation key check | `NIST.FIPS.203` 7.2 | "ML-KEM.Encaps shall not be run with an encapsulation key that has not been checked as above." | An encapsulation key object exists only after the check. |
| How often a key is checked | `NIST.SP.800-227` 3.2 | "then the module is not required to check that input again." | A key is checked once, when its key object is built (Rulings). |
| How often a decapsulation key is checked | `NIST.FIPS.203` 7.3 | "checking of the decapsulation key need not be performed by the decapsulating party, nor with every execution of ML-KEM.Decaps." | The same. |
| How often a ciphertext is checked | `NIST.FIPS.203` 7.3 | "checking shall be performed with every execution of ML-KEM.Decaps." | The ciphertext's length is checked on every decapsulation, so every function that takes a ciphertext takes its length. |
| What the decapsulation key check shows | `NIST.FIPS.203` 7.3 | "It is important to note that this checking process does not guarantee that" | The Section 7.3 checks do not show that an imported expanded key is a key pair. Import adds a round trip (Rulings). |
| Where key-generation randomness comes from | `NIST.SP.800-133r2` 3.2 | "Any random value required by the key-generating module shall be generated within that module" | Key generation draws its seed from the module's generator and never takes one from the caller. |
| Where signing randomness comes from | `NIST.FIPS.204` 5.4 | "shall be generated by the cryptographic module that generates the signature" | In hedged signing the module draws `rnd`. No service takes it from the caller. |
| Which generator | `NIST.FIPS-140-3-IG` D.I | "then an approved RBG shall be used to provide these values." | `rnd`, the seeds and the encapsulation value `m` come from an approved generator. |
| Generator strength, ML-KEM | `NIST.FIPS.203` 3.3 | "this RBG shall have a security strength of at least 128 bits for ML-KEM-512, at least 192 bits for ML-KEM-768, and at least 256 bits for ML-KEM-1024." | A generator below the parameter set's strength is refused with `RbgTooWeak`. |
| Generator strength, ML-DSA | `NIST.FIPS.204` 3.6.1 | "For ML-DSA-44, the RBG should have a security strength of at least 192 bits and shall have a security strength of at least 128 bits." | 192 bits is required for ML-DSA-44. The "should" is taken as the requirement. |
| Generator strength, ML-DSA-65 and ML-DSA-87 | `NIST.FIPS.204` 3.6.1 | "a security strength of at least 192 bits for ML-DSA-65 and 256 bits for ML-DSA-87" | A generator below the parameter set's strength is refused with `RbgTooWeak`, in key generation and in signing. |
| Signing self-test | `NIST.FIPS-140-3-IG` 10.3.A | "signature generation CAST for either the" | Each parameter set has a signing self-test, of the hedged algorithm under a fixed `rnd`. |
| No floating point, ML-KEM | `NIST.FIPS.203` 3.3 | "Implementations of ML-KEM shall not use floating-point arithmetic" | `oxicrypt-ml-kem` has no floating-point type or operation. |
| No floating point, ML-DSA | `NIST.FIPS.204` 3.6.4 | "Implementations of ML-DSA shall not use floating-point arithmetic" | `oxicrypt-ml-dsa` has no floating-point type or operation. |
| Hedged or deterministic | `NIST.FIPS.204` 3.4 | "Only implementing the hedged variant (i.e., without the deterministic variant) is sufficient to guarantee interoperability." | Hedged signing is the only signing service (Rulings). |
| Internal functions | `NIST.FIPS.204` 6 | "Other than for testing purposes, the interfaces for key generation and signature generation specified in this section should not be made available to applications, as any random values required for key generation and signature generation shall be generated by the cryptographic module." | The internal ML-DSA key generation and signing are test entry points. |
| Internal functions, ML-KEM | `NIST.FIPS.203` 3.3 | "The interfaces for these functions should not be made available to applications other than for testing purposes." | The three internal ML-KEM functions are test entry points. |
| Pure or pre-hash | `NIST.FIPS.204` 5.4 | "In general, the “pure” ML-DSA version is preferred." | Pure ML-DSA only (Rulings). |
| Context string | `NIST.FIPS.204` 5.4 | "The context string has a maximum length of 255 bytes." | A longer context is refused with `InvalidInput` before anything is computed, in signing and in verification. |
| Lengths in verification | `NIST.FIPS.204` 6.3 | "it shall return false whenever the length of either of these inputs differs from its specified length." | Verification takes the lengths of the public key and the signature and accepts neither at another length. |
| Where μ may be computed | `NIST.PQC-FAQ` answer | "Computing mu in a different cryptographic module is explicitly permitted by FIPS 204" | An interface that takes μ is permitted. The module does not offer it. |
| What computing μ requires | `NIST.PQC-FAQ` answer | "mu must, at minimum, have a validated implementation of SHAKE256" | The module cannot tell what computed a μ it is handed, so it computes μ itself from a streamed message (Rulings). |
| An imported expanded signing key | `NIST.FIPS.204` 7.2 | "Hence, skDecode should only be run on inputs that come from trusted sources." | Import of an expanded signing key checks every field it can and computes the rest again. |
| A stored seed | `NIST.SP.800-227` 3.2 | "A random seed used for key generation may be stored as private data for the purpose of recomputing the same key pair at a later time." | Key generation can return the seed, and a key can be imported from one (Rulings). |
| How an ML-KEM seed is protected | `NIST.FIPS.203` 3.3 | "is sensitive data and shall be treated with the same safeguards as a decapsulation key" | The seed type wipes itself and has the same restrictions as a key object. |
| How an ML-DSA seed is protected | `NIST.FIPS.204` 3.6.3 | "is sensitive data and shall be treated with the same safeguards as a private key." | The same. |
| Intermediate values, ML-DSA | `NIST.FIPS.204` 3.6.3 | "implementations of ML-DSA shall ensure that any potentially sensitive intermediate data is destroyed as soon as it is no longer needed." | Every secret intermediate is wiped before the function returns, on every path. A `Signer` keeps `rnd` and the hash state while its signature is in progress, which is as long as they are needed, and wipes them when it finishes, fails or is dropped. |
| Intermediate values, ML-KEM | `NIST.FIPS.203` 3.3 | "implementers shall ensure that intermediate data is destroyed as soon as it is no longer needed." | The same. |
| Intermediate values of a KEM | `NIST.SP.800-227` 3.2 | "All intermediate values used in any given KEM algorithm (i.e., KeyGen, Encaps, Decaps) shall be destroyed before the algorithm terminates." | The same, the digest outputs that hold `σ`, `K` and `r` included. |
| One use of an ephemeral key pair | `NIST.SP.800-227` 4.2, RS6 | "be used for only one execution of key-establishment via a KEM and shall be de-" | The module enforces it: an ephemeral decapsulation key is consumed and destroyed by one decapsulation (Rulings). |
| Use of the shared secret | `NIST.FIPS-140-3-IG` D.S | "A shared secret key that is established using a KEM can then be used with approved symmetric-key cryptographic algorithms (e.g., AES)" | The shared secret is returned as a key. No derivation step is required after decapsulation. |
| Keys from a key derivation function | `NIST.FIPS-140-3-IG` D.M | "SP 800-108 KDFs may not be used to generate asymmetric keys directly." | No service derives a key pair of either algorithm from a key derivation function. |
| Loop bounds, ML-DSA | `NIST.FIPS.204` Appendix C | "Implementations should not bound the number of iterations in these loops or the amount of output that is extracted from the XOFs when executing these functions." | No loop of ML-DSA has a bound, the signing loop included. |
| Loop bounds, ML-KEM | `NIST.FIPS.203` Appendix B | "Implementations should not bound this loop, if at all possible." | The sampling loop of ML-KEM has no bound. |
| Side channels | `NIST.SP.800-227` 3.3 | "propriate countermeasures against side-channel attacks." | Timing is measured, and the Security Policy claims only what is measured. |
| When Section 7.12 applies | `NIST.FIPS-140-3-IG` 12.A | "specific attacks, this section is applicable and AS12.01 through AS12.04 (as applicable) shall be addressed" | A public timing claim is made under Section 7.12, with its limits stated. |
| Hybrid schemes | `NIST.FIPS-140-3-IG` D.S | "a module shall implement, at minimum, all five of the following:" | The module claims no hybrid. ML-KEM alone is offered (Rulings). |
| What the module claims for a KEM | `NIST.CMVP.KEM-guidance-SP800-140Br1` KEM-Full is NOT claimed, item 2 | "The SFI table would NOT indicate KEM-Full but would still indicate KEM-Encap" | The Security Policy lists KEM-Encap and KEM-Decap and not KEM-Full. |
| Which ML-KEM values are CSPs | `NIST.CMVP.KEM-guidance-SP800-140Br1` Table 24 | "[CSP] Decapsulation key(s) in a key pair" | The decapsulation key and the shared secret are CSPs and the encapsulation key is a PSP. |
| ML-KEM strengths | `NIST.CMVP.KEM-guidance-SP800-140Br1` footnote 1 | "Use security strength of 128 bits for ML-KEM-512, 192 bits for ML-KEM-768, and 256 bits for ML-KEM-1024." | The strengths the Security Policy states. |

## User outcomes

A Rust caller generates a key pair and receives key objects, never private-key bytes. The caller encapsulates with an `EncapsulationKey`, decapsulates with a `DecapsulationKey`, and signs with a `SigningKey`. A key that arrives as bytes becomes an object through a constructor that checks it once. A caller that must store a private key asks key generation for the seed and imports it later. A key made elsewhere is imported as a seed or as an expanded key.

A caller who wants forward secrecy generates an ephemeral ML-KEM key pair. The decapsulation key decapsulates one ciphertext, and the compiler refuses a second use because the call takes the key by value.

A caller signs a message of any length by feeding it in parts to a `Signer`, and verifies the same way with a `Verifier`. Every signature is hedged. The caller never supplies `rnd`, a seed for key generation, or μ.

A C caller holds handles in place of key bytes, passes the length of every input and the capacity of every output, and reads sizes from macros in the header. A buffer of the wrong size is refused with a code. Every function's comment lists its return codes in the order the function checks.

An operator sees every parameter set of both algorithms self-tested at power-up, and a failed test of any of them stops the module.
A reviewer finds a timing measurement for ML-KEM decapsulation and for ML-DSA signing, with the limits of each stated beside its verdict.

## Interfaces

### ML-KEM in Rust

Each of the modules `ml_kem_512`, `ml_kem_768` and `ml_kem_1024` of `oxicrypt-ml-kem` has the following.

```rust
pub struct EncapsulationKey { /* checked bytes */ }
pub struct DecapsulationKey { /* boxed, wiped on drop */ }
pub struct EphemeralDecapsulationKey { /* boxed, wiped on drop */ }
pub struct Seed { /* 64 bytes, wiped on drop */ }
pub struct SharedSecret { /* 32 bytes, wiped on drop */ }

pub fn generate<R: Rbg>(rbg: &mut R) -> Result<(EncapsulationKey, DecapsulationKey), Error>;
pub fn generate_with_seed<R: Rbg>(rbg: &mut R) -> Result<(Seed, EncapsulationKey, DecapsulationKey), Error>;
pub fn generate_ephemeral<R: Rbg>(rbg: &mut R) -> Result<(EncapsulationKey, EphemeralDecapsulationKey), Error>;

impl EncapsulationKey {
    pub fn from_bytes(ek: &[u8]) -> Result<Self, Error>;
    pub fn as_bytes(&self) -> &[u8; EK_LEN];
    pub fn encapsulate<R: Rbg>(&self, rbg: &mut R) -> Result<(SharedSecret, [u8; CT_LEN]), Error>;
}
impl DecapsulationKey {
    pub fn import_seed(seed: &Seed) -> Result<(EncapsulationKey, Self), Error>;
    pub fn import_expanded(dk: &[u8]) -> Result<Self, Error>;
    pub fn decapsulate(&self, ct: &[u8]) -> Result<SharedSecret, Error>;
}
impl EphemeralDecapsulationKey {
    pub fn decapsulate(self, ct: &[u8]) -> Result<SharedSecret, Error>;
}
impl Seed {
    pub fn from_bytes(seed: &[u8; 64]) -> Self;
    pub fn as_bytes(&self) -> &[u8; 64];
}
impl SharedSecret {
    pub fn as_bytes(&self) -> &[u8; 32];
}

pub fn check_encapsulation_key(ek: &[u8]) -> Result<bool, Error>;
pub fn check_decapsulation_key(dk: &[u8]) -> Result<bool, Error>;
```

- **Key objects.** `DecapsulationKey`, `EphemeralDecapsulationKey`, `Seed` and `SharedSecret` wipe their bytes on drop and implement none of `Clone`, `Copy`, `PartialEq`, `Eq`, `Hash`, `Display`, `Deref` and `AsRef<[u8]>`. Their `Debug` prints the type name and nothing else. `EncapsulationKey` is public data and is `Clone`. No function of the crate returns a decapsulation key, a seed or a shared secret in a plain array.
- **Key generation.** `generate`, `generate_with_seed` and `generate_ephemeral` draw `d` and `z` from `rbg`, compute the pair, run the pairwise test and return. `generate_with_seed` also returns the seed `d‖z`. The seed of an ephemeral pair is never returned.
- **An ephemeral key and other processes.** An `EphemeralDecapsulationKey` records the process that made it, read from `oxicrypt_platform::process_id` as a DRBG reads it. `decapsulate` in another process returns `InvalidInput`, and the copy is wiped as the call drops it, so a key copied by `fork` cannot be used a second time.
- **The pairwise test** encapsulates with the new `ek` under a fixed `m`, decapsulates the result with the new `dk` and compares the two shared secrets with `oxicrypt_module::ct_eq`. A mismatch, or any error inside the test, puts the module in its error state and returns `ConditionalTestFailed`.
- **`EncapsulationKey::from_bytes`** runs the type check and the modulus check of FIPS 203 Section 7.2. A key that fails either is refused with `InvalidInput`.
- **`DecapsulationKey::import_seed`** computes the pair from the seed and runs the pairwise test. A failure puts the module in its error state, because the module computed both halves.
- **`DecapsulationKey::import_expanded`** runs the type check and the hash check of FIPS 203 Section 7.3, then one round trip: it encapsulates with the `ek` inside `dk` under a fixed `m`, decapsulates with `dk` and compares. A key that fails a check or the round trip is refused with `InvalidInput`, and the module stays operational, because the mismatch is in the caller's data.
- **Decapsulation** checks the ciphertext's length on every call and refuses another length with `InvalidInput`. A ciphertext of the right length that does not decrypt to itself yields the implicit-rejection secret and `Ok`, as FIPS 203 specifies. The comparison of the two ciphertexts is `oxicrypt_module::ct_eq`, and the crate holds no byte comparison of its own.
- **`check_encapsulation_key` and `check_decapsulation_key`** run exactly the checks of Sections 7.2 and 7.3 and return the verdict. An input of the wrong length fails the type check, so it is `Ok(false)` and not an error. They are the functions the algorithm tests of the key checks call.
- **Service identifiers.** Key generation runs under `MlKem512Keygen`, encapsulation under `MlKem512Encaps`, decapsulation under `MlKem512Decaps`, `EncapsulationKey::from_bytes` and `check_encapsulation_key` under `MlKem512Encaps`, `check_decapsulation_key` under `MlKem512Decaps`. Seed import runs under `MlKem512ImportSeed`, whose value is 660 (661 and 662 for the other two sets). Import of an expanded key runs under `MlKem512ImportKey`. The three `ImportKey` values of ML-KEM and the three of ML-DSA follow the highest value in use, and no other service has had them. Each profile allows an import service exactly where it allows the key generation of the same parameter set.
- **Order of checks and results**, the same in every function that makes the check:
  1. Module not operational: `NotOperational`.
  2. Service not allowed by the profile: `AlgorithmRestricted`.
  3. An `EphemeralDecapsulationKey`, a `Signer` or a `Verifier` used in another process than the one that made it, or one that an earlier failure wiped: `InvalidInput`.
  4. An input of the wrong length, other than a public key or a signature given to verification, or a context longer than 255 bytes: `InvalidInput`. A key that fails its check or its round trip: `InvalidInput`. The two key-check functions are the exception: from them a wrong length or a failed check is the verdict `Ok(false)`, given after the final state check.
  5. A generator below the parameter set's strength: `RbgTooWeak`.
  6. A failed draw: the generator's own error, `Uninstantiated`, `EntropyUnavailable`, `Busy`, or `NotOperational` when the module fails during the draw.
  7. A failed pairwise test: `ConditionalTestFailed`, with the module in its error state.
  8. Module not operational at the final state check: `NotOperational`, and the result is wiped.
- **Arithmetic on secret values.** No secret value is an operand of `/` or `%`, and no branch depends on one. Reduction and compression use multiplication, shifts and masks.
- **Digests and squeezes.** Every call that produces a digest writes it with `finalize_into`, into storage that is wiped where the output is secret, and none returns a digest by value. A SHAKE object's `finalize`, which ends absorbing and returns nothing, is not such a call. Every squeeze uses the form that returns `Result`. `oxicrypt-ml-dsa` follows the same rule.
- **Test entry points.** `keygen_internal`, `encaps_internal` and `decaps_internal` exist only under `testing-interfaces`. `seam::corrupt_next_dk` and `seam::disarm` exist only under `fault-injection`.
- **Cargo features.** The crate has `testing-interfaces` and `fault-injection`. It has no `parallel` feature and does not depend on `rayon`.

Sizes in bytes:

| Parameter set | `EK_LEN` | `DK_LEN` | `CT_LEN` | Generator strength |
|---|---|---|---|---|
| ML-KEM-512 | 800 | 1632 | 768 | 128 |
| ML-KEM-768 | 1184 | 2400 | 1088 | 192 |
| ML-KEM-1024 | 1568 | 3168 | 1568 | 256 |

### ML-DSA in Rust

Each of the modules `ml_dsa_44`, `ml_dsa_65` and `ml_dsa_87` of `oxicrypt-ml-dsa` has the following.

```rust
pub struct SigningKey { /* boxed, wiped on drop */ }
pub struct Seed { /* 32 bytes, wiped on drop */ }
pub struct Signer { /* holds tr, rnd and the hash state of μ, wiped on drop */ }
pub struct Verifier { /* holds the public key and the hash state of μ */ }
pub enum SignatureError { Mismatch, Module(Error) }

pub fn generate<R: Rbg>(rbg: &mut R) -> Result<([u8; PK_LEN], SigningKey), Error>;
pub fn generate_with_seed<R: Rbg>(rbg: &mut R) -> Result<(Seed, [u8; PK_LEN], SigningKey), Error>;

impl SigningKey {
    pub fn import_seed(seed: &Seed) -> Result<([u8; PK_LEN], Self), Error>;
    pub fn import_expanded(sk: &[u8]) -> Result<([u8; PK_LEN], Self), Error>;
    pub fn sign<R: Rbg>(&self, rbg: &mut R, message: &[u8], ctx: &[u8]) -> Result<[u8; SIG_LEN], Error>;
    pub fn signer<R: Rbg>(&self, rbg: &mut R, ctx: &[u8]) -> Result<Signer, Error>;
}
impl Signer {
    pub fn update(&mut self, part: &[u8]) -> Result<(), Error>;
    pub fn finish(self, key: &SigningKey) -> Result<[u8; SIG_LEN], Error>;
}
pub fn verify(pk: &[u8], message: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), SignatureError>;
impl Verifier {
    pub fn new(pk: &[u8], ctx: &[u8]) -> Result<Self, Error>;
    pub fn update(&mut self, part: &[u8]) -> Result<(), Error>;
    pub fn finish(self, sig: &[u8]) -> Result<(), SignatureError>;
}
impl Seed {
    pub fn from_bytes(seed: &[u8; 32]) -> Self;
    pub fn as_bytes(&self) -> &[u8; 32];
}
```

- **Key objects.** `SigningKey` and `Seed` follow the rules of the ML-KEM key objects above. No function of the crate returns a signing key or a seed in a plain array, and no function outside the test entry points takes a signing key as bytes except `import_expanded`.
- **Key generation** draws `ξ` from `rbg`, computes the pair, runs the pairwise test and returns the public key and the key object. `generate_with_seed` also returns `ξ`.
- **The pairwise test** signs a fixed message with the new key through the internal signing function under a zero `rnd` and verifies the signature with the new public key. A failed verification, or any error inside the test, puts the module in its error state and returns `ConditionalTestFailed`.
- **`SigningKey::import_seed`** computes the pair from the seed and runs the pairwise test. A failure puts the module in its error state.
- **`SigningKey::import_expanded`** checks the length, decodes `s1` and `s2` and refuses any coefficient outside `[-η, η]`, computes `t = A·s1 + s2` again from `ρ`, `s1` and `s2`, and compares the `t0` and the `tr` it derives with the ones in the key through `oxicrypt_module::ct_eq`. A key that fails any of these is refused with `InvalidInput`, and the module stays operational. A key that passes then takes the pairwise test, and a failure there puts the module in its error state. The public key it returns is the one it computed.
- **Signing is hedged.** `sign` and `signer` draw the 32 bytes of `rnd` from `rbg`. A `Signer` keeps its `rnd` until `finish` uses it, so `finish` takes no generator, and a generator that is busy or fails is met before any part of the message is fed. No service signs with a `rnd` the caller chose or with zero bytes.
- **The signing loop has no bound.** No function returns an error because a number of iterations was reached, and no sampling loop asserts a limit. The counter `κ` is 16 bits wide, as `ExpandMask` takes it, and its addition wraps.
- **A signer and its key.** A `Signer` holds `tr`, `rnd` and the hash state and no reference to the key, so a C handle and a Rust object are the same thing. `finish` takes the key again and refuses one whose `tr` differs with `InvalidInput`. A `Signer` implements none of the traits the key objects are refused, `Clone` among them, so one `rnd` serves one signature.
- **A signer or verifier that fails, or changes process.** An `update` that is refused before it absorbs, by the module's state or the profile, leaves the object as it was. An `update` whose absorb fails wipes the object, and every later call on it returns `InvalidInput`. A `Signer` and a `Verifier` record the process that made them, as an ephemeral ML-KEM key does, and every call on one in another process returns `InvalidInput`.
- **Streaming.** `signer` and `Verifier::new` start SHAKE256 over `tr`, the prefix and the context. `update` absorbs a part of the message. `finish` completes μ and signs or verifies. `sign` and `verify` are the same computation over one part. A signature made in parts verifies in one part and the reverse. No service takes μ. The one function that does is the test entry point `sign_iteration`.
- **Verification results.** `verify` and `Verifier::finish` return `Ok(())` for a signature that verifies. A public key or a signature of the wrong length is `SignatureError::Mismatch`, the false of FIPS 204 Section 3.6.2, and so is a signature that the algorithm rejects for any reason, a malformed hint included. `Verifier::new` therefore accepts a public key of any length, and `finish` gives the verdict. A context longer than 255 bytes is `SignatureError::Module(InvalidInput)`, and `Error::InvalidInput` from `Verifier::new`. A module failure is `SignatureError::Module` with its error.
- **Service identifiers.** Key generation runs under `MlDsa44Keygen`, `sign`, `signer`, `update` and `finish` of a `Signer` under `MlDsa44Sign`, `verify` and every `Verifier` function under `MlDsa44Verify`. Seed import runs under `MlDsa44ImportSeed`, whose value is 663 (664 and 665 for the other two sets), and import of an expanded key under `MlDsa44ImportKey`, whose value no other service has had.
- **Order of checks and results** is the order given for ML-KEM, with the final state check before `Mismatch`: a verdict is returned only by a module that is still operational.
- **Secret-dependent code.** The norm checks read every coefficient and have no early return, the centring of a coefficient uses masks, and the hint is computed for the whole vector without a short cut. The number of iterations of the signing loop and the running time of `SampleInBall` vary with values that the algorithm treats as public once a signature is issued, and the crate's documentation names both as not constant time.
- **`verify_internal`** is public, hidden from the documentation and without a service gate, because the integrity test calls it before the module is operational. It is no service. `cast::verify_cast` is the verification self-test.
- **Test entry points**, only under `testing-interfaces`: `keygen_internal(xi)`, `sign_internal(sk, m_prime, rnd)`, `SigningKey::sign_with_rnd(&self, message, ctx, rnd)`, which is `sign` with the caller's `rnd` and serves the algorithm tests that fix it, `SigningKey::signer_with_rnd(&self, ctx, rnd)`, which is `signer` with the caller's `rnd` and lets those tests feed a message in parts, and `sign_iteration(sk, mu, rho_pp, kappa) -> Result<bool, Error>`, which runs one iteration of the signing loop from an expanded key, a message representative, the mask seed `ρ''` and a counter, says whether the iteration was accepted, and serves the timing target. `seam::corrupt_next_pk` and `seam::disarm` exist only under `fault-injection`.
- **Cargo features.** The crate has `testing-interfaces`, `fault-injection` and `parallel`. It has no `accel-keccak` feature. `parallel` computes cells of the public matrix on other threads, changes no result, and stays outside the validated configuration.

Sizes in bytes:

| Parameter set | `PK_LEN` | `SK_LEN` | `SIG_LEN` | Generator strength |
|---|---|---|---|---|
| ML-DSA-44 | 1312 | 2560 | 2420 | 192 |
| ML-DSA-65 | 1952 | 4032 | 3309 | 192 |
| ML-DSA-87 | 2592 | 4896 | 4627 | 256 |

### The batched matrix expansion

The batched matrix expansion is the only code that fills the public matrix. It is always compiled and always used, and the crate holds no second path that fills one cell at a time. It is not an implementation in the sense of `prd/module.md`: it calls `Sponge4` of `oxicrypt-sha`, whose `permute4` is the dispatch site of the four-way permutation. `prd/hash-and-hmac.md` defines that operation, its portable and AVX2 implementations, their self-tests and their selection by the module's acceleration setting, and this document adds nothing to them.

- **The last group.** The cells are taken four at a time. When fewer than four remain, as for the 30 cells of ML-DSA-65 and for a row under `parallel`, the group still runs through `Sponge4`: the unused lanes absorb the input of the group's last cell and their output is discarded. The expansion creates no single-stream SHAKE128 object.
- **What the self-tests run.** The key generation self-test of each parameter set compares a public key that depends on every cell of the matrix. It runs during power-up, before the acceleration setting is stored, so it runs the expansion over the portable permutation. Each implementation of the four-way permutation has an entry of its own in `KATS` of `oxicrypt-sha`, and a permutation is selected only after its entry has passed.
- **What the crate's tests run.** They compare every cell with SHAKE128 computed one stream at a time, with the setting off and, on a processor with AVX2, with it on.
- **Squeezing.** The expansion squeezes through `Sponge4::squeeze_4_checked(&mut self, outs: [&mut [u8]; 4]) -> Result<(), Error>`, which `oxicrypt-sha` has beside `squeeze_4`. It refuses what `squeeze_4` refuses, fills the outputs with zeros and returns the error, and the expansion returns it to its caller.

### Self-tests

`KATS` of `oxicrypt-ml-kem` has, for each of the three parameter sets, key generation from fixed `d` and `z`, encapsulation from a fixed `m`, decapsulation of a valid ciphertext and decapsulation of a rejected one. `KATS` of `oxicrypt-ml-dsa` has, for each of the three parameter sets, key generation from a fixed seed, signing under a fixed `rnd`, signing of a message chosen so that the loop takes each applicable rejection at least once, and verification. The applicable rejections are the checks on `z`, on `r0` and on the number of ones in the hint for every parameter set, and the check on `ct0` for ML-DSA-44 as well. All of them run at power-up under every profile. No statement and no test holds a total that an added implementation changes.

### The C interface

Sizes are macros of `oxicrypt.h`: `OXI_ML_KEM_512_ENCAPSULATION_KEY_LEN`, `OXI_ML_KEM_512_DECAPSULATION_KEY_LEN`, `OXI_ML_KEM_512_CIPHERTEXT_LEN`, `OXI_ML_KEM_SEED_LEN` (64), `OXI_ML_KEM_SHARED_SECRET_LEN` (32), `OXI_ML_DSA_44_PUBLIC_KEY_LEN`, `OXI_ML_DSA_44_SIGNING_KEY_LEN`, `OXI_ML_DSA_44_SIGNATURE_LEN`, `OXI_ML_DSA_SEED_LEN` (32), `OXI_ML_DSA_CONTEXT_MAX_LEN` (255), and the same for the other parameter sets.

Handle types, one per parameter set: `OxiMlKem512EncapsulationKey`, `OxiMlKem512DecapsulationKey`, `OxiMlKem512EphemeralKey`, `OxiMlDsa44SigningKey`, `OxiMlDsa44Signer`, `OxiMlDsa44Verifier`.

| C function | Arguments after the handle or generator | Rust counterpart in `oxicrypt` |
|---|---|---|
| `oxi_ml_kem_512_decapsulation_key_new_generate_rbg` | `OxiDrbg *rbg`, `ek_out`, `ek_cap`, `OxiMlKem512DecapsulationKey **out` | `MlKem512DecapsulationKey::generate` |
| `oxi_ml_kem_512_decapsulation_key_new_generate_with_seed_rbg` | the same, and `seed_out`, `seed_cap` | `MlKem512DecapsulationKey::generate_with_seed` |
| `oxi_ml_kem_512_decapsulation_key_new_import_seed` | `seed`, `seed_len`, `ek_out`, `ek_cap`, `out` | `MlKem512DecapsulationKey::import_seed` |
| `oxi_ml_kem_512_decapsulation_key_new_import` | `dk`, `dk_len`, `out` | `MlKem512DecapsulationKey::import_expanded` |
| `oxi_ml_kem_512_decapsulation_key_decapsulate` | `const` key, `ct`, `ct_len`, `secret_out`, `secret_cap` | `MlKem512DecapsulationKey::decapsulate` |
| `oxi_ml_kem_512_decapsulation_key_free` | key | `Drop` |
| `oxi_ml_kem_512_ephemeral_key_new_generate_rbg` | `rbg`, `ek_out`, `ek_cap`, `OxiMlKem512EphemeralKey **out` | `MlKem512EphemeralKey::generate` |
| `oxi_ml_kem_512_ephemeral_key_decapsulate` | `OxiMlKem512EphemeralKey **key`, `ct`, `ct_len`, `secret_out`, `secret_cap` | `MlKem512EphemeralKey::decapsulate`, by value |
| `oxi_ml_kem_512_ephemeral_key_free` | key | `Drop` |
| `oxi_ml_kem_512_encapsulation_key_new` | `ek`, `ek_len`, `OxiMlKem512EncapsulationKey **out` | `MlKem512EncapsulationKey::from_bytes` |
| `oxi_ml_kem_512_encapsulation_key_encapsulate_rbg` | `const` key, `rbg`, `ct_out`, `ct_cap`, `secret_out`, `secret_cap` | `MlKem512EncapsulationKey::encapsulate` |
| `oxi_ml_kem_512_encapsulation_key_free` | key | `Drop` |
| `oxi_ml_dsa_44_signing_key_new_generate_rbg` | `rbg`, `pk_out`, `pk_cap`, `OxiMlDsa44SigningKey **out` | `MlDsa44SigningKey::generate` |
| `oxi_ml_dsa_44_signing_key_new_generate_with_seed_rbg` | the same, and `seed_out`, `seed_cap` | `MlDsa44SigningKey::generate_with_seed` |
| `oxi_ml_dsa_44_signing_key_new_import_seed` | `seed`, `seed_len`, `pk_out`, `pk_cap`, `out` | `MlDsa44SigningKey::import_seed` |
| `oxi_ml_dsa_44_signing_key_new_import` | `sk`, `sk_len`, `pk_out`, `pk_cap`, `out` | `MlDsa44SigningKey::import_expanded` |
| `oxi_ml_dsa_44_signing_key_sign_rbg` | `const` key, `rbg`, `msg`, `msg_len`, `ctx`, `ctx_len`, `sig_out`, `sig_cap` | `MlDsa44SigningKey::sign` |
| `oxi_ml_dsa_44_signing_key_free` | key | `Drop` |
| `oxi_ml_dsa_44_signer_new_rbg` | `const` key, `rbg`, `ctx`, `ctx_len`, `OxiMlDsa44Signer **out` | `MlDsa44SigningKey::signer` |
| `oxi_ml_dsa_44_signer_update` | signer, `data`, `data_len` | `MlDsa44Signer::update` |
| `oxi_ml_dsa_44_signer_finish` | `OxiMlDsa44Signer **signer`, `const` key, `sig_out`, `sig_cap` | `MlDsa44Signer::finish`, by value |
| `oxi_ml_dsa_44_signer_free` | signer | `Drop` |
| `oxi_ml_dsa_44_verify_signature` | `pk`, `pk_len`, `msg`, `msg_len`, `ctx`, `ctx_len`, `sig`, `sig_len` | `Module::ml_dsa_44_verify_signature` |
| `oxi_ml_dsa_44_verifier_new` | `pk`, `pk_len`, `ctx`, `ctx_len`, `OxiMlDsa44Verifier **out` | `MlDsa44Verifier::new` |
| `oxi_ml_dsa_44_verifier_update` | verifier, `data`, `data_len` | `MlDsa44Verifier::update` |
| `oxi_ml_dsa_44_verifier_finish` | `OxiMlDsa44Verifier **verifier`, `sig`, `sig_len` | `MlDsa44Verifier::finish`, by value |
| `oxi_ml_dsa_44_verifier_free` | verifier | `Drop` |

The table has 27 functions for one parameter set of each algorithm, so the interface has 81. They are appended to `abi/v4.txt`, and the ABI number stays 4. Their prototypes, for ML-KEM-512 and ML-DSA-44:

```c
int  oxi_ml_kem_512_decapsulation_key_new_generate_rbg(OxiDrbg *rbg, uint8_t *ek_out, uintptr_t ek_cap, OxiMlKem512DecapsulationKey **out);
int  oxi_ml_kem_512_decapsulation_key_new_generate_with_seed_rbg(OxiDrbg *rbg, uint8_t *ek_out, uintptr_t ek_cap, uint8_t *seed_out, uintptr_t seed_cap, OxiMlKem512DecapsulationKey **out);
int  oxi_ml_kem_512_decapsulation_key_new_import_seed(const uint8_t *seed, uintptr_t seed_len, uint8_t *ek_out, uintptr_t ek_cap, OxiMlKem512DecapsulationKey **out);
int  oxi_ml_kem_512_decapsulation_key_new_import(const uint8_t *dk, uintptr_t dk_len, OxiMlKem512DecapsulationKey **out);
int  oxi_ml_kem_512_decapsulation_key_decapsulate(const OxiMlKem512DecapsulationKey *key, const uint8_t *ct, uintptr_t ct_len, uint8_t *secret_out, uintptr_t secret_cap);
void oxi_ml_kem_512_decapsulation_key_free(OxiMlKem512DecapsulationKey *key);
int  oxi_ml_kem_512_ephemeral_key_new_generate_rbg(OxiDrbg *rbg, uint8_t *ek_out, uintptr_t ek_cap, OxiMlKem512EphemeralKey **out);
int  oxi_ml_kem_512_ephemeral_key_decapsulate(OxiMlKem512EphemeralKey **key, const uint8_t *ct, uintptr_t ct_len, uint8_t *secret_out, uintptr_t secret_cap);
void oxi_ml_kem_512_ephemeral_key_free(OxiMlKem512EphemeralKey *key);
int  oxi_ml_kem_512_encapsulation_key_new(const uint8_t *ek, uintptr_t ek_len, OxiMlKem512EncapsulationKey **out);
int  oxi_ml_kem_512_encapsulation_key_encapsulate_rbg(const OxiMlKem512EncapsulationKey *key, OxiDrbg *rbg, uint8_t *ct_out, uintptr_t ct_cap, uint8_t *secret_out, uintptr_t secret_cap);
void oxi_ml_kem_512_encapsulation_key_free(OxiMlKem512EncapsulationKey *key);

int  oxi_ml_dsa_44_signing_key_new_generate_rbg(OxiDrbg *rbg, uint8_t *pk_out, uintptr_t pk_cap, OxiMlDsa44SigningKey **out);
int  oxi_ml_dsa_44_signing_key_new_generate_with_seed_rbg(OxiDrbg *rbg, uint8_t *pk_out, uintptr_t pk_cap, uint8_t *seed_out, uintptr_t seed_cap, OxiMlDsa44SigningKey **out);
int  oxi_ml_dsa_44_signing_key_new_import_seed(const uint8_t *seed, uintptr_t seed_len, uint8_t *pk_out, uintptr_t pk_cap, OxiMlDsa44SigningKey **out);
int  oxi_ml_dsa_44_signing_key_new_import(const uint8_t *sk, uintptr_t sk_len, uint8_t *pk_out, uintptr_t pk_cap, OxiMlDsa44SigningKey **out);
int  oxi_ml_dsa_44_signing_key_sign_rbg(const OxiMlDsa44SigningKey *key, OxiDrbg *rbg, const uint8_t *msg, uintptr_t msg_len, const uint8_t *ctx, uintptr_t ctx_len, uint8_t *sig_out, uintptr_t sig_cap);
void oxi_ml_dsa_44_signing_key_free(OxiMlDsa44SigningKey *key);
int  oxi_ml_dsa_44_signer_new_rbg(const OxiMlDsa44SigningKey *key, OxiDrbg *rbg, const uint8_t *ctx, uintptr_t ctx_len, OxiMlDsa44Signer **out);
int  oxi_ml_dsa_44_signer_update(OxiMlDsa44Signer *signer, const uint8_t *data, uintptr_t data_len);
int  oxi_ml_dsa_44_signer_finish(OxiMlDsa44Signer **signer, const OxiMlDsa44SigningKey *key, uint8_t *sig_out, uintptr_t sig_cap);
void oxi_ml_dsa_44_signer_free(OxiMlDsa44Signer *signer);
int  oxi_ml_dsa_44_verify_signature(const uint8_t *pk, uintptr_t pk_len, const uint8_t *msg, uintptr_t msg_len, const uint8_t *ctx, uintptr_t ctx_len, const uint8_t *sig, uintptr_t sig_len);
int  oxi_ml_dsa_44_verifier_new(const uint8_t *pk, uintptr_t pk_len, const uint8_t *ctx, uintptr_t ctx_len, OxiMlDsa44Verifier **out);
int  oxi_ml_dsa_44_verifier_update(OxiMlDsa44Verifier *verifier, const uint8_t *data, uintptr_t data_len);
int  oxi_ml_dsa_44_verifier_finish(OxiMlDsa44Verifier **verifier, const uint8_t *sig, uintptr_t sig_len);
void oxi_ml_dsa_44_verifier_free(OxiMlDsa44Verifier *verifier);
```

- **Pointers that may be NULL.** `msg`, `ctx` and `data` may be NULL when their length is 0, and one of them that is NULL with another length is refused with `InvalidInput = 5`. Every other pointer is required.
- **Wrapper types.** Each handle type has one wrapper type in `oxicrypt`, named without the `Oxi` prefix, that owns its handle, frees it on drop and borrows nothing: `MlDsa44Signer` holds no reference to its `MlDsa44SigningKey`, and its `finish(self, key)` takes the key. Public keys, ciphertexts and signatures cross as the byte arrays `MlKem512Ciphertext`, `MlDsa44PublicKey` and `MlDsa44Signature` and as `&[u8]` on input. An encapsulation key crosses as `[u8; ML_KEM_512_ENCAPSULATION_KEY_LEN]`, and `MlKem512EncapsulationKey` and `MlKem512DecapsulationKey` name the handle wrappers. A seed is the wiped `MlKem512Seed` or `MlDsa44Seed`, and a shared secret the wiped `SharedSecret`. A wrapper whose `update` fails in its absorb is refused afterwards, as its handle is.
- **A handle output.** Once `out` has passed the NULL, range and overlap checks, `*out` is set to NULL, and it holds a handle only on return 0. Before those checks pass, `*out` is not written.

- **Lengths.** Every input pointer has a length and every output pointer a capacity. An input whose length is not the parameter set's is refused with `InvalidInput = 5`, except a public key or a signature given to verification, where a wrong length is `TagMismatch = 22`. `oxi_ml_dsa_44_verifier_new` accepts a public key of any length, as `Verifier::new` does, and `oxi_ml_dsa_44_verifier_finish` gives the verdict. An output whose capacity is below the size it receives is refused with `BufferTooSmall = 11`. A function writes exactly the size the header's macro names.
- **Order of checks and return codes.** Every function that returns a code follows the seven steps of `prd/drbg.md`, written out here with this family's causes. Within a step the causes are checked in the order written. Each function's header comment and its wrapper's rustdoc list its codes in this order. The three calls that consume a handle begin with an order of their own, given below, the free functions return nothing, and the retired functions make only their NULL-pointer and state checks.
  1. Pointers. A required pointer is NULL: `NullPointer = 10`, reported before any other fault. Then `InvalidInput = 5` for a pointer that may be NULL and is NULL with a non-zero length, a length or capacity above `SIZE_MAX / 2`, a range that passes the end of the address space, a handle of another kind or parameter set, or an output or a handle that overlaps another range.
  2. Module not operational: `NotOperational = 1`.
  3. The profile refuses the service, and then the profile refuses the generator: `AlgorithmRestricted = 6`.
  4. A generator, an ephemeral key, a signer or a verifier made in another process: `InvalidInput = 5`.
  5. A generator, an ephemeral key, a signer or a verifier in use by another thread: `Busy = 32`.
  6. The inputs. `InvalidInput = 5` for an input of the wrong length, other than a public key or a signature given to verification, for a context longer than 255 bytes, for a signer or verifier that an earlier failed absorb wiped, and for a signer finished with another key than it was made with. Then an output capacity below the size: `BufferTooSmall = 11`. Then a generator below the parameter set's strength: `RbgTooWeak = 31`.
  7. The operation, in this order. Memory for a handle or a staging buffer cannot be had: `Internal = 255`. A failed draw: `Uninstantiated = 8`, `EntropyUnavailable = 33`, `Busy = 32` when the generator is reseeding, or `NotOperational = 1` when the module fails during the draw. A key that fails its check or its round trip: `InvalidInput = 5`. A failed pairwise test: `ConditionalTestFailed = 3`, with the module in its error state. Module not operational when the output is written: `NotOperational = 1`. A signature that does not verify, or a public key or signature of the wrong length in verification: `TagMismatch = 22`.
- **Handles and other processes.** A key handle of the three static kinds, `OxiMlKem512EncapsulationKey`, `OxiMlKem512DecapsulationKey` and `OxiMlDsa44SigningKey`, is only read by the calls that use it. It has no busy guard, any number of threads may use it at once, except free, and a child process after `fork` uses its copy. An ephemeral key, a signer and a verifier change or end with a call. Each has a busy guard and records the process that made it, and a copy in a child process is refused at step 4 and freed unused with the free function. An `update` refused at steps 1 to 6 leaves a signer or verifier as it was. An `update` whose absorb fails wipes it.
- **What the caller must keep.** A call that consumes a handle, and a free function, need exclusive use of the handle and of the pointer that holds it: no other call on that handle may be running or begin until it returns, and a handle is not used after it is freed. The busy guard reports two calls that meet on a live signer, verifier or ephemeral key. It cannot protect an allocation that another thread frees, and the header says so.
- **Outputs.** Every output is staged and written by `write_all` or `write_out`, which read the module's state again. On any return other than 0 every output buffer is either untouched or zero. Staged copies, public ones included, are wiped.
- **Handles that one call consumes.** `oxi_ml_kem_512_ephemeral_key_decapsulate`, `oxi_ml_dsa_44_signer_finish` and `oxi_ml_dsa_44_verifier_finish` take a pointer to the handle, and they check in an order of their own, the handle before every other argument:
  1. `key` or `*key` is NULL: `NullPointer = 10`. Nothing is touched. `key` is read before any other argument is checked.
  2. `*key` is a handle made in another process, or of another kind or parameter set: `InvalidInput = 5`. The handle and `*key` are left as they are.
  3. The handle is in use by another thread: `Busy = 32`. The handle and `*key` are left as they are, and the caller may call again. The call holds the handle's guard from here until it returns.
  4. From here the call owns the handle. It is wiped and freed and `*key` is set to NULL on every return, whatever the code, and the remaining checks follow in the order of the list above from its step 1.

  None of the three draws from a generator, so no code of a generator reaches a call that has taken a handle.
- **A signer and its key.** A signer holds `tr`, `rnd` and the hash state, and no private key. `oxi_ml_dsa_44_signer_new_rbg` draws `rnd`, and `oxi_ml_dsa_44_signer_finish` takes the key again and refuses a key whose `tr` differs.
- **Free functions** accept NULL and return nothing. They are no services and have no gate: they work in every module state and in a child process, wipe the whole allocation, and leave a handle of another kind alone.
- **One input helper.** The functions in Review scope read caller memory through one helper, which checks NULL, the wrapping range and the overlap. `lib.rs` holds no second or third form of it for these functions.
- **Wrappers.** Each function has the counterpart the table names in the `oxicrypt` crate, and its types follow the rules of the key objects above. `oxicrypt/src/secret.rs` keeps the seed types and `SharedSecret`, and holds no type that carries an expanded private key out of the module.

### C functions of earlier ABI numbers

All 24 stay declared until ABI 5 and are marked deprecated in the header, each naming its replacement. None has a wrapper in `oxicrypt`.

All 24 are retired: `oxi_ml_kem_512_keygen_rbg`, `oxi_ml_kem_512_expand_key`, `oxi_ml_kem_512_encapsulate_rbg`, `oxi_ml_kem_512_decapsulate`, `oxi_ml_dsa_44_keygen_rbg`, `oxi_ml_dsa_44_expand_key`, `oxi_ml_dsa_44_sign`, `oxi_ml_dsa_44_verify`, and the same for the other parameter sets. Each takes a key, a ciphertext or a signature as a pointer with no length, so the module has no length to check, and most take or return a private key as bytes. `oxi_ml_dsa_44_sign` has no generator to draw `rnd` from. Every call that passes its NULL-pointer and state checks returns `AlgorithmRestricted = 6` under every profile, reads no caller memory, writes none and computes nothing. The header says that from these functions the code means the function is retired.

### Algorithm testing

The harness registers these capabilities and answers their vectors through the functions named.

| Capability | Registration | Function |
|---|---|---|
| ML-KEM key generation | `keyGen`, revision `FIPS203`, three parameter sets | `keygen_internal` |
| ML-KEM encapsulation and decapsulation | `encapDecap`, revision `FIPS203-tr1`, functions `encapsulation`, `decapsulation`, `encapsulationKeyCheck`, `decapsulationKeyCheck`, `keyFormats` `expanded` and `seed` | `encaps_internal`; decapsulation through `DecapsulationKey::import_expanded` or `import_seed` and then `decapsulate`, so the key check is on the tested path; the two check functions |
| ML-DSA key generation | `keyGen`, revision `FIPS204` | `keygen_internal` |
| ML-DSA signing | `sigGen`, revision `FIPS204-tr1`, `deterministic` true and false, `signatureInterfaces` `internal` and `external`, `preHash` `pure`, `externalMu` false, `keyFormats` `expanded` and `seed` | `sign_internal` and `sign_with_rnd`; half of the external cases are fed in parts through a `Signer` made by `signer_with_rnd` |
| ML-DSA verification | `sigVer`, revision `FIPS204`, both interfaces, `pure`, `externalMu` false | `verify_internal`, `verify`; half of the external cases through a `Verifier` in parts |

Deterministic signing is registered because the vectors with known rejection counts require it. It is reached only through the test entry points and is no service.

### Timing targets

`tools/ct-validation` has three targets, each in the form of the existing ones. Each has a twin under `fixture`, named with the suffix `_leaky`, whose running time depends on a secret byte and which the tool reports as a leak.

- **`ml_kem_decaps_rejection`.** One decapsulation key. One class decapsulates valid ciphertexts and the other ciphertexts that take the implicit rejection.
- **`ml_kem_decaps_key`.** Valid ciphertexts. One class uses a fixed decapsulation key and the other a fresh key per measurement.
- **`ml_dsa_sign`.** One iteration of the signing loop from fixed public values, through the test entry point `sign_iteration`: the computation of `z`, the decomposition of `w`, the norm checks and the hint. One class uses a fixed `s1`, `s2`, `t0` and mask seed, and the other draws them at random inside their ranges, and the inputs of both classes are chosen so that the iteration ends at the same check. Whole signing is not timed, because the number of iterations depends on the key and would show a difference where the code has no flaw.

A verdict holds for the inputs, the processor and the compiler of its run.

### Other files that follow

- **`oxi`.** The six commands use the key objects, and their grammar is:

  ```
  oxi ml-dsa keygen <44|65|87>     --pk FILE --seed FILE
  oxi ml-dsa pubkey <44|65|87>     (--seed FILE | --key FILE) --pk FILE
  oxi ml-dsa sign   <44|65|87>     (--seed FILE | --key FILE) --sig FILE [--ctx HEX] [--] [MESSAGE]
  oxi ml-dsa verify <44|65|87>     --pk FILE --sig FILE [--ctx HEX] [--] [MESSAGE]
  oxi ml-kem keygen <512|768|1024> --ek FILE --seed FILE
  oxi ml-kem pubkey <512|768|1024> --seed FILE --ek FILE
  oxi ml-kem encaps <512|768|1024> --ek FILE --ct FILE [--ss FILE]
  oxi ml-kem decaps <512|768|1024> (--seed FILE | --key FILE) --ct FILE [--ss FILE]
  ```

  `keygen` draws the seed inside the module and writes it to the new owner-only file `--seed` names, 32 bytes for ML-DSA and the 64 bytes `d‖z` for ML-KEM. `sign` and `decaps` import that file with `import_seed`, or an expanded key made elsewhere from the file `--key` names with `import_expanded`. `pubkey` imports a key the same way and writes the public key that import returns, so a public key can be computed again from a stored seed. No command takes a seed or a key on the command line, and none writes an expanded private key. `sign` and `verify` feed the message to a `Signer` or `Verifier` in parts as they read it. The exit codes are those of `prd/oxi-pq-and-how-tos.md`, with these causes: a seed or key file of the wrong length is the usage error 2; a key file of the right length that the module refuses as no valid key is 2 as well, with the file named on stderr; a failed pairwise test is 1; a public key or a signature file of the wrong length given to `verify` is 5, the verdict the module gives.
- **`prd/oxi-pq-and-how-tos.md`** agrees with this document. Its command grammar, its seed flags, its exit-code rows for `verify` and for a key file, its statements on deterministic signing, on the bound of the signing loop, on key checks made at every call and on the number of ML-KEM self-tests, and the entries of its Out of scope that this document delivers, state what this document states.
- **`prd/hash-and-hmac.md`** agrees with this document. Its statements on the `accel-keccak` feature of `oxicrypt-ml-dsa`, its Open risk R8 and the entries that leave a self-test and a selection of the batched matrix expansion to this review are replaced by a reference to "The batched matrix expansion", and its tables list `Sponge4::squeeze_4_checked`.
- **`tools/oxicrypt-integrity-sign`** imports its 32-byte seed with `import_seed` and signs through `sign_with_rnd` under a zero `rnd`, so that a library's integrity signature is reproducible. It is a build tool outside the module.
- **Checks that hold counts or names of this family** agree with the code: `CAST_ROWS` of `scripts/check-cast-vectors.py` and the vector extraction script beside it, the tables of `tools/doc-guard` for digest call sites, byte comparisons, self-test names and the validated configuration, the count in `scripts/check-lama-coverage.ts`, `docs/validation/validated-configuration.toml`, `oxicrypt/tests/pins.rs`, `docs/llm-api-manifest/llm-api.yaml`, `docs/cavp-mapping`, and the watch list of `scripts/check-unsafe-safety-comments.sh`, which names `pq.rs`.
- **User documents** describe the key objects, import, hedged signing and streaming: `docs/usage.md`, `docs/api.md`, `docs/integration.md`, `README.md`, the how-tos and `examples/README.md`. Both crates' `Cargo.toml` and README name all three parameter sets.
- **`docs/power-up-performance.md`** carries the measured time of both crates' self-tests.

## States and transitions

| State | Event | Result |
|---|---|---|
| Not initialised, or self-tests running | any service call, in C one that has passed its pointer checks | `NotOperational`; nothing computed, no output |
| Self-tests running | a self-test of either algorithm, any parameter set, fails | error state; initialisation returns the failure |
| Operational | key generation, pairwise test passes | key objects returned; operational |
| Operational | key generation or seed import, pairwise test fails | `ConditionalTestFailed`; no key; error state |
| Operational | import of an expanded key that fails a check or the round trip | `InvalidInput`; no key; operational |
| Operational | import of an expanded ML-DSA key that passes validation and fails the pairwise test | `ConditionalTestFailed`; no key; error state |
| Operational | decapsulation with a static key | shared secret; key unchanged; operational |
| Operational | decapsulation with an ephemeral key, any result once the call owns the key | key wiped and gone; operational unless the module failed |
| Operational | decapsulation of a ciphertext of the right length that is rejected | implicit-rejection secret, `Ok`; operational |
| Operational | `finish` of a signer or verifier, any result once the call owns it | signer or verifier wiped and gone |
| Operational | a C call that consumes a handle and returns from its first three steps | handle and the caller's pointer unchanged |
| Operational | a service of a parameter set the profile does not allow | `AlgorithmRestricted`; nothing computed |
| Operational | a retired C function | `AlgorithmRestricted = 6`; nothing computed |
| Operational | the call's own pairwise test or draw fails and puts the module in the error state | the code of that failure, `ConditionalTestFailed` or `EntropyUnavailable`; outputs wiped |
| Operational | the module enters the error state during a call for another reason | `NotOperational` at the draw or at the final state check; outputs wiped |
| Error | any service call, in C one that has passed its pointer checks | `NotOperational`; nothing computed |
| Any | drop or free of a key, seed, secret, signer or verifier | its bytes are wiped; no state change |

## Failure paths

In C, "untouched" covers every byte buffer. A handle output `*out` is not written when a pointer or range check of step 1 fails, and is NULL on every later return other than 0.

| Failure | Caller's data | Result |
|---|---|---|
| A required pointer is NULL (C) | outputs untouched | `NullPointer = 10` |
| A pointer that may be NULL is NULL with a non-zero length, a length or capacity above `SIZE_MAX / 2`, a range past the end of the address space, a handle of another kind or parameter set, or an output or handle that overlaps another range (C) | outputs untouched; a consuming call leaves its own handle as it found it when that handle is the one refused, and has freed it when the fault is in another argument | `InvalidInput = 5` |
| Module not operational at entry | outputs untouched | `NotOperational` (1) |
| Service not allowed by the profile, a generator the profile refuses, or a retired C function | outputs untouched | `AlgorithmRestricted` (6) |
| An ephemeral key, signer or verifier of another process; in C a generator of another process as well | outputs untouched; a consuming C call leaves its own handle as it found it; in Rust the copy is wiped as the call drops it | `InvalidInput` (5) |
| A generator, ephemeral key, signer or verifier in use by another thread (C) | outputs untouched; a consuming call leaves the handle and `*key` as they are | `Busy = 32` |
| An input of the wrong length, other than a public key or signature in verification and other than the input of a key-check function; a context longer than 255 bytes | outputs untouched | `InvalidInput` (5) |
| A key-check function given a wrong length or a key that fails its check | none | `Ok(false)` |
| A signer finished with another key | signer wiped and gone, in C freed with `*signer` NULL; signature buffer untouched | `InvalidInput` (5) |
| An `update` whose absorb fails | the signer or verifier is wiped | the error of the absorb, and `InvalidInput` (5) from every later call on it |
| An output capacity below the size (C) | outputs untouched | `BufferTooSmall = 11` |
| A generator below the required strength | outputs untouched | `RbgTooWeak` (31) |
| Memory for a handle or a staging buffer cannot be had (C) | outputs untouched | `Internal = 255` |
| A failed draw, a generator that is reseeding and a module that fails during the draw included | outputs untouched; intermediates wiped; no handle has been consumed | `Uninstantiated` (8), `EntropyUnavailable` (33), `Busy` (32) or `NotOperational` (1) |
| A key that fails its check or round trip at construction | no key object | `InvalidInput` (5) |
| A failed pairwise test on a pair the module computed | no key object; intermediates wiped | `ConditionalTestFailed` (3); error state |
| Module leaves the operational state during the call | outputs zero or untouched; result wiped | `NotOperational` (1) |
| A public key or signature of the wrong length in verification, or a signature of the right length that does not verify | none | `SignatureError::Mismatch` (`TagMismatch = 22`), after the final state check |
| A ciphertext of the right length that is rejected | the implicit-rejection secret is written | `Ok` (0) |

## Numbers

| Number | Value | Derivation | Load it is sized for |
|---|---|---|---|
| ML-KEM key, ciphertext and secret sizes | the sizes table of ML-KEM in Rust; shared secret 32 bytes, seed 64 bytes | FIPS 203 Table 3 | one key pair, one ciphertext |
| ML-DSA key and signature sizes | the sizes table of ML-DSA in Rust; seed 32 bytes | FIPS 204 Table 2 | one key pair, one signature |
| Context string | at most 255 bytes | FIPS 204 Section 5.4 | one signature |
| Message length | no limit in the streaming interface; one slice in the one-shot calls | SHAKE256 absorbs input of any length | messages larger than memory |
| Generator strength | 128, 192, 256 bits for ML-KEM; 192, 192, 256 for ML-DSA | FIPS 203 Section 3.3, FIPS 204 Section 3.6.1 | each key generation, encapsulation and signature |
| Signing loop iterations | no bound | FIPS 204 Appendix C | every signature |
| Uses of an ephemeral decapsulation key | 1 | SP 800-227 Section 4.2 | one key establishment |
| Four self-tests of ML-KEM-1024, measured | 511.97 µs | `cargo bench -p oxicrypt-bench --bench power_up`, median of 10 samples, one core of a Ryzen 7 4800H under KVM, rustc 1.97.1 | one power-up |
| Four self-tests of ML-DSA-87 and one signing case of ML-DSA-44, measured | 4.3935 ms | the same run | one power-up |
| Whole power-up through `oxi_init` | 225.97 ms | the same run | one power-up |
| ML-KEM self-tests, three parameter sets, expected | 1.04 ms | per set, key computation with its pairwise test plus one decapsulation, from `cargo bench -p oxicrypt-bench --bench ml_kem` in the same run: 204.87 µs, 329.98 µs and 508.25 µs; the third agrees with the measured 511.97 µs | one power-up |
| ML-DSA self-tests, three parameter sets, expected | below 15 ms | three times the measured 4.3935 ms, as an upper estimate: ML-DSA-87 is the slowest set and is whole in that figure | one power-up |
| Timing measurement | 100,000 samples per class; a leak at t of 5 or more, a warning at 3 or more | the defaults of `tools/ct-validation` | one verdict per target |

The two rows marked expected are estimates. The measured figures are those of `docs/power-up-performance.md`, and the measurement is repeated at each release. A self-test is cut back only by a ruling on a measurement.

## Platform behaviour relied on

| Behaviour | Confirmed by |
|---|---|
| The compiler emits no division instruction and no branch for the masked arithmetic on secret values | the three timing targets; a verdict holds for the processor and compiler of its run |
| `oxicrypt_module::ct_eq` is not inlined, so its compiled code can be found and read | its `#[inline(never)]` attribute and the `secret_eq` timing target |
| AVX2 is detected at run time before the four-way permutation is selected | the acceleration rules of `prd/module.md` and the forced-acceleration run named there |
| A child process after `fork` holds a copy of every handle | POSIX `fork`; the header says which copies the child may use and which it frees unused |

## Parity with the existing surface

Columns: **Rust** is a counterpart in the `oxicrypt` crate. **Lengths** is that every pointer has a length or capacity and is checked for NULL, wrapping and overlap. **Gate** is the operational and profile checks made first. **Final** is the final state check before output. **No secret by value** is that no private key, seed or shared secret is returned in a plain array.

| Function | Rust | Lengths | Gate | Final | No secret by value | Disposition |
|---|---|---|---|---|---|---|
| `keygen`, `keygen_with_seed`, `expand_key` of `oxicrypt-ml-kem` | n/a | n/a | Y | Y | N | in scope: replaced by `generate`, `generate_with_seed`, `generate_ephemeral` and `DecapsulationKey::import_seed` |
| `encapsulate` of `oxicrypt-ml-kem` (bytes) | n/a | n/a | Y | Y | N | in scope: replaced by `EncapsulationKey::encapsulate` |
| `decapsulate` of `oxicrypt-ml-kem` (bytes) | n/a | n/a | Y | N | N | in scope: replaced by `DecapsulationKey::decapsulate` and `EphemeralDecapsulationKey::decapsulate` |
| `check_encapsulation_key`, `check_decapsulation_key` | n/a | n/a | Y | N | n/a | in scope: each makes the final state check and takes a slice |
| `keygen_internal`, `encaps_internal`, `decaps_internal` of `oxicrypt-ml-kem` | n/a | n/a | n/a | n/a | n/a | consistent: test entry points |
| `seam::corrupt_next_dk`, `seam::disarm` of `oxicrypt-ml-kem` | n/a | n/a | n/a | n/a | n/a | consistent: under `fault-injection` |
| `keygen`, `keygen_with_seed`, `expand_key` of `oxicrypt-ml-dsa` | n/a | n/a | Y | Y | N | in scope: replaced by `generate`, `generate_with_seed` and `SigningKey::import_seed` |
| `sign` of `oxicrypt-ml-dsa` (bytes, deterministic) | n/a | n/a | Y | N | n/a | in scope: replaced by `SigningKey::sign`, hedged |
| `verify` of `oxicrypt-ml-dsa` | n/a | n/a | Y | N | n/a | in scope: takes slices, makes the final state check, returns `SignatureError` |
| `verify_internal` | n/a | n/a | n/a | n/a | n/a | consistent: ungated by a ruling |
| `keygen_internal`, `sign_internal` of `oxicrypt-ml-dsa` | n/a | n/a | n/a | n/a | n/a | consistent: test entry points |
| `verify_cast` | n/a | n/a | n/a | n/a | n/a | consistent: self-test |
| `seam::corrupt_next_pk`, `seam::disarm` of `oxicrypt-ml-dsa` | n/a | n/a | n/a | n/a | n/a | consistent: under `fault-injection` |
| `oxi_ml_kem_512_keygen_rbg`, `oxi_ml_kem_768_keygen_rbg`, `oxi_ml_kem_1024_keygen_rbg` | Y | N | Y | Y | N | in scope: retired, refuses until ABI 5, its wrapper is removed |
| `oxi_ml_kem_512_expand_key`, `oxi_ml_kem_768_expand_key`, `oxi_ml_kem_1024_expand_key` | Y | N | Y | Y | N | in scope: retired, refuses until ABI 5, its wrapper is removed |
| `oxi_ml_kem_512_decapsulate`, `oxi_ml_kem_768_decapsulate`, `oxi_ml_kem_1024_decapsulate` | Y | N | Y | Y | N | in scope: retired, refuses until ABI 5, its wrapper is removed |
| `oxi_ml_kem_512_encapsulate_rbg`, `oxi_ml_kem_768_encapsulate_rbg`, `oxi_ml_kem_1024_encapsulate_rbg` | Y | N | Y | Y | Y | in scope: retired, refuses until ABI 5, its wrapper is removed |
| `oxi_ml_dsa_44_keygen_rbg`, `oxi_ml_dsa_65_keygen_rbg`, `oxi_ml_dsa_87_keygen_rbg` | Y | N | Y | Y | N | in scope: retired, refuses until ABI 5, its wrapper is removed |
| `oxi_ml_dsa_44_expand_key`, `oxi_ml_dsa_65_expand_key`, `oxi_ml_dsa_87_expand_key` | Y | N | Y | Y | N | in scope: retired, refuses until ABI 5, its wrapper is removed |
| `oxi_ml_dsa_44_sign`, `oxi_ml_dsa_65_sign`, `oxi_ml_dsa_87_sign` | Y | N | Y | Y | n/a | in scope: retired, refuses until ABI 5, its wrapper is removed |
| `oxi_ml_dsa_44_verify`, `oxi_ml_dsa_65_verify`, `oxi_ml_dsa_87_verify` | Y | N | Y | N | n/a | in scope: retired, refuses until ABI 5, its wrapper is removed |
| `keygen_rbg`, `expand_key`, `encapsulate_rbg`, `decapsulate` of `pq.rs` (shared bodies) | n/a | N | Y | Y | N | in scope: replaced by the bodies of the handle functions |
| `keygen_pair_rbg` of `pq.rs` | n/a | n/a | n/a | n/a | n/a | consistent: the body of the SLH-DSA functions, reviewed in `prd/slh-dsa-module-drawn-seeds.md` |
| `array`, `admit` of `pq.rs` | n/a | n/a | n/a | n/a | n/a | consistent: private helpers, the length conversion and the service gate of the bodies above |
| `oxi_test_corrupt_next_dk_ml_kem`, `oxi_test_corrupt_next_pk_ml_dsa` | n/a | n/a | n/a | n/a | n/a | consistent: test interface of `oxicrypt-test.h` |
| `generate`, `generate_with_seed`, `generate_ephemeral`, `EncapsulationKey::from_bytes`, `EncapsulationKey::encapsulate`, `DecapsulationKey::import_seed`, `DecapsulationKey::import_expanded`, `DecapsulationKey::decapsulate`, `EphemeralDecapsulationKey::decapsulate` (added) | n/a | n/a | Y | Y | Y | consistent |
| `SigningKey::import_seed`, `SigningKey::import_expanded`, `SigningKey::sign`, `SigningKey::signer`, `Signer::update`, `Signer::finish`, `Verifier::new`, `Verifier::update`, `Verifier::finish` (added) | n/a | n/a | Y | Y | Y | consistent |
| `SigningKey::sign_with_rnd`, `SigningKey::signer_with_rnd`, `sign_iteration` (added) | n/a | n/a | n/a | n/a | n/a | consistent: test entry points |
| `generate`, `generate_with_seed` of `oxicrypt-ml-dsa` (added) | n/a | n/a | Y | Y | Y | consistent |
| `Seed::from_bytes`, `Seed::as_bytes`, `SharedSecret::as_bytes`, `EncapsulationKey::as_bytes` of both crates (added) | n/a | n/a | n/a | n/a | Y | consistent: they compute nothing, and a seed or secret is read through a reference to its wiped storage |
| the 27 `oxi_ml_kem_*` functions of The C interface that return a code (added) | Y | Y | Y | Y | Y | consistent |
| the 36 `oxi_ml_dsa_*` functions of The C interface that return a code (added) | Y | Y | Y | Y | Y | consistent |
| the 9 `oxi_ml_kem_*_free` and 9 `oxi_ml_dsa_*_free` functions (added) | Y | n/a | n/a | n/a | n/a | consistent: no service, no gate |

## Memory safety and verification

| Check | Target | What it shows | Disposition |
|---|---|---|---|
| `SAFETY` comments | `crates/oxicrypt-ffi/src/pq.rs`, the `oxi_ml_kem*` and `oxi_ml_dsa*` functions of `lib.rs`, the one input helper they call, and their wrappers in `oxicrypt/src/ops.rs`; `oxicrypt-ml-kem` and `oxicrypt-ml-dsa` forbid `unsafe` | every unsafe block states why its contract holds, `clippy::undocumented_unsafe_blocks` reports none, and `scripts/check-unsafe-safety-comments.sh` watches `pq.rs` and these functions | in scope |
| Kani | the pointer, length, capacity and overlap checks of every function of The C interface; the writes of `write_all` and `write_out`; the handle check of the eighteen handle types | the checks accept no range outside the stated ones, for any pointer and any length up to `SIZE_MAX`; the writers write only the bytes they are given, for three buffers of up to 16 bytes each; a handle of another kind or parameter set is refused; a consuming call leaves the handle and `*key` as they are on a return from its first three steps, and leaves `*key` NULL on every later return. The proofs assume the exclusive use the header requires of a caller | in scope |
| Fuzzing | `crates/oxicrypt-ffi/fuzz/fuzz_targets/pq_handles.rs`, over every function of The C interface and the 24 of earlier ABI numbers, with arbitrary keys, seeds, ciphertexts, signatures, lengths and call orders | no crash, no out-of-bounds access, every return a documented code, no retired function that computes, and no input that makes import, decapsulation or verification return a code outside its contract | in scope |
| Miri | the unit tests of both crates for encodings, key checks, import validation, one fixed key of each parameter set through encapsulation, decapsulation, signing in parts, verification and drop; the `pq` test module of `oxicrypt-ffi`, as its own part of `scripts/run-miri.sh`; not the tests that start a child process or end in the error state, and not those that draw real entropy, which run from a fixed generator under Miri | no undefined behaviour on the paths the tests run, the drop-and-wipe of every key object, signer and verifier included | in scope |

## Comments

Every source file this change touches meets the **Comments** rules of `AGENTS.md` when the change lands, over the whole file and not only its changed lines. A comment that is none of the kinds those rules list is removed. A comment that claims a property is backed by a test that fails without it, says that the property is unproven, or is removed.

## Security Policy

Each statement names the clause it answers.

- **ML-KEM as a service.** The policy lists ML-KEM-512, ML-KEM-768 and ML-KEM-1024 with KEM-Encap and KEM-Decap and without KEM-Full, under Scenario 1 of IG D.S, with the sentence the CMVP's KEM guidance gives for a module that offers the KEM as a service, and says that the module complies with SP 800-227 (IG D.S).
- **Key checks.** The policy says that the encapsulation and decapsulation key checks of FIPS 203 Sections 7.2 and 7.3 run once when a key object is built, that the ciphertext check runs on every decapsulation, and that both key checks are CAVP-tested (IG D.S, SP 800-227 Section 3.2).
- **Ephemeral keys.** The policy says that an ephemeral decapsulation key is destroyed by its one decapsulation and that the module enforces it (SP 800-227 RS6).
- **Signatures.** ML-DSA-44, ML-DSA-65 and ML-DSA-87, pure, hedged, with `rnd` drawn by the module. The policy says that deterministic signing, HashML-DSA and signing from a message representative computed outside the module are not services (FIPS 204 Sections 3.4, 5.2 and 5.4).
- **Service rows** exist per parameter set for key generation, encapsulation, decapsulation, signing, verification, import of a seed and import of an expanded key (IG 2.4.C). Import rows make no claim that the module generated the key.
- **SSPs.** The decapsulation key and the shared secret are CSPs and the encapsulation key is a PSP, with the strengths 128, 192 and 256 bits (CMVP KEM guidance). The ML-DSA signing key is a CSP and its public key a PSP. How the seeds are listed waits for an answer (Open risks R3).
- **Self-tests.** The policy names, for each parameter set of each algorithm, the self-tests of Interfaces, and says that the decapsulation test covers both paths and the signing test every applicable rejection. It holds no total.
- **Pairwise tests.** The policy says that every generated pair is tested before it is returned, how each algorithm's test is formed, that seed import and expanded-key import run a test although IG 10.3.A requires none, and which failures put the module in its error state (IG 10.3.A, ISO/IEC 19790 7.10.1).
- **Random values.** Every seed, `m` and `rnd` comes from the module's approved generator, at the strengths of Numbers, and the policy says that ML-DSA-44 requires 192 bits (IG D.I, FIPS 203 Section 3.3, FIPS 204 Section 3.6.1).
- **Zeroisation.** Key objects, seeds, shared secrets, signers and verifiers are wiped on drop or free, and intermediates before each function returns (FIPS 203 Section 3.3, FIPS 204 Section 3.6.3, SP 800-227 Section 3.2).
- **Timing.** The policy states the verdict of each timing target with the processor, compiler and inputs of its run, and names as not constant time the iteration count of the signing loop and `SampleInBall`. The claim is made under ISO/IEC 19790 Section 7.12 (IG 12.A).
- **Not services.** The internal functions of both algorithms and signing under a caller's `rnd` are test entry points, excluded from the validated configuration with `testing-interfaces` (FIPS 203 Section 3.3, FIPS 204 Section 6). The retired C functions are named as refusing.

## This revision

This revision is the review of both crates and of their C functions. The released code meets none of the criteria of this document's group in `ISA.md`, ISC-637 to ISC-675.

Added: the key objects, seed and shared-secret types of both crates; `generate`, `generate_with_seed` and `generate_ephemeral`; import of a seed and of an expanded key, with twelve `Service` names, six of them new values and six the renamed `ExpandKey` values 660 to 665; hedged signing; `Signer` and `Verifier`; `SignatureError` for ML-DSA; self-tests for ML-KEM-512, ML-KEM-768, ML-DSA-65 and the missing ML-DSA-44 functions; the batched matrix expansion as the only path that fills the matrix; `Sponge4::squeeze_4_checked` in `oxicrypt-sha`; the test entry point `sign_iteration`; 81 C functions, 18 handle types and the size macros; their wrappers; three timing targets; a fuzz target; Kani proofs and a Miri part for the post-quantum functions.

Removed from the Rust crates: `keygen`, `keygen_with_seed`, `expand_key`, `encapsulate`, `decapsulate`, `sign` over bytes, the bound of 1000 on the signing loop and the `InvalidInput` it produced, the `parallel` feature of `oxicrypt-ml-kem`, the `accel-keccak` feature of `oxicrypt-ml-dsa`, the crates' own byte comparison, and the 30 `Module` methods and the expanded-key types of `oxicrypt`.

Changed: `verify` returns `Result<(), SignatureError>` and takes slices; the key-check functions take slices; the 24 C functions of earlier ABI numbers refuse with 6; the `oxi` commands take `--seed FILE` and `--key FILE` in place of `--sk`, `--dk` and the hex seed flags, and `pubkey` computes a public key from a stored seed where `keygen` with a seed flag did; `prd/oxi-pq-and-how-tos.md` and `prd/hash-and-hmac.md` are edited to agree with this document.

What breaks: every Rust caller of either crate or of the 30 wrappers, and every C program that calls one of the 24 functions of earlier ABI numbers. Such a program still links and gets code 6 at run time. A key file written by an earlier `oxi` holds an expanded key and is read with `--key`. Signatures are no longer reproducible for a given key and message. The ABI number stays 4.

`ROADMAP.md` lists, under the ABI 5 cutover, the removal of the 24 deprecated functions, and loses the entries this document takes over when the code that delivers them lands.

## Rulings

- Forms of a private key (ruled 2026-12-29): the module handles a private key as an expanded key and as a seed. Key generation can return the seed, and a key can be imported in either form.
- Seed supplied by a caller (ruled 2026-12-29): a seed enters only through an import service, named as import, with no claim that the module generated the key. Key generation always draws its own seed.
- Where the ML-KEM key checks run (ruled 2026-12-29): once, when a key object is built. Encapsulation and decapsulation take the object. The ciphertext check runs on every decapsulation.
- Deterministic signing (ruled 2026-12-29): hedged signing only, because the module always has its generator. The deterministic form is a test entry point.
- HashML-DSA (ruled 2026-12-29): pure ML-DSA only. The streaming interface serves the large messages pre-hash exists for.
- Message representative (ruled 2026-12-29): signing and verifying from μ is a streaming interface in which the module computes μ. A μ computed elsewhere is not accepted, because the module cannot tell what computed it.
- Parameter sets of a self-test (ruled 2026-12-29): each self-test runs every parameter set the profile allows, for each function. Self-tests take the widest coverage, the measured power-up time is in Numbers, and a self-test is cut back only on a measurement that shows power-up has become inefficient.
- Timing targets (ruled 2026-12-29): this document adds them for ML-KEM decapsulation with implicit rejection and for ML-DSA signing with its rejection loop.
- Hybrid schemes (ruled 2026-12-29): none here. A hybrid gets its own document.
- Vectorised code (ruled 2026-12-29): only the batched matrix expansion that exists, with its self-test and its selection. New vectorised arithmetic stays out.
- The batched matrix expansion as the only path (ruled 2026-12-31): it is always used and the crate has no one-cell path, so ML-DSA has one implementation and nothing to select. This reads the ruling above as met without a self-test or a selection of the expansion's own: its self-test is the key generation self-test of each parameter set, which runs it over the portable permutation, and the selection is that of the four-way permutation under it, which `prd/hash-and-hmac.md` owns and self-tests per implementation. The alternative, two paths with a self-test and a dispatch site each, adds an implementation for no measured gain.
- What the ML-DSA timing target measures (ruled 2026-12-31): one iteration of the signing loop, and not whole signing with its loop as the ruling above words it. The number of iterations depends on the key and the message, so whole signing shows a difference between two classes where the code has no flaw, and a target that always reports a leak measures nothing. The loop's iteration count is named as not constant time.
- Where the `rnd` of a streamed signature is drawn (at merge): when the signer is made, and the signer keeps it. A generator that is busy or fails is then met before the message is fed, and `finish` draws nothing, so no failure of a generator costs a caller a message that cannot be fed again. The alternative, a draw in `finish`, frees the signer on a `Busy` that the caller could have waited out.
- Handles and other processes (at merge): a static key, as a handle or a Rust object, works in a child process after `fork`, and its handle has no busy guard, as for RSA, so a server that loads a key and then forks its workers keeps it. An ephemeral key, a signer and a verifier are refused in another process, in Rust and in C, because a copy would give one key two uses or two signatures one `rnd`. `prd/ecdh-ecdsa.md` leaves the copy of an ECDH key undetected, and this document takes the stronger rule.
- Order of checks where the earlier documents differ (at merge): the seven steps of `prd/drbg.md`, with a handle's kind checked among the pointers as `prd/hash-and-hmac.md` checks a handle's header, memory that cannot be had reported in the operation, and a handle output set to NULL once its pointer has passed. `prd/rsa.md` checks a key's kind after the busy check, reports memory before the inputs and leaves `*out` unwritten on failure. Each family's header lists its own order, and no function belongs to both.
- What a caller must keep (at merge): exclusive use of a handle for a call that consumes or frees it, as `prd/drbg.md` requires for free. A guard inside an allocation cannot outlive it, so the library reports a meeting of two calls on a live handle and promises nothing for a handle another thread has freed.
- `prd/oxi-pq-and-how-tos.md` and `prd/hash-and-hmac.md` (at merge): on the commands, keys, signing and self-tests of these two algorithms this document governs, and both state what it states. The parts are named under "Other files that follow".
- One use of an ephemeral ML-KEM key pair (ruled 2026-12-29): the module enforces it. A static key stays reusable.
- `verify_internal` (ruled 2026-11-23): it stays public and ungated, because the integrity test calls it before the module is operational and FIPS 204 Section 6 restricts key generation and signing interfaces, not verification.
- Pairwise test inside key generation (at merge): it runs every time before the pair is returned, the stronger of the two moments IG 10.3.A permits.
- Combined self-tests (at merge): not used, although IG 10.3.B permits two combinations.
- Rejection paths of the signing self-test (at merge): every applicable one, three for ML-DSA-65 and ML-DSA-87 and four for ML-DSA-44, although IG 10.3.A says "should".
- Generator strength at signing (at merge): signing requires the strength key generation requires for the parameter set, although FIPS 204 Section 3.6.1 sets none for `rnd`, so a signature is never hedged with less than its key was made with.
- The message of the ML-KEM pairwise test (at merge): a fixed `m`, although FIPS 203 Section 7.1 describes the check with random bytes, because a fixed value makes the test repeatable and draws nothing from a generator the import functions do not take.
- Loop bounds (at merge): none, as FIPS 203 and FIPS 204 recommend.
- Test entry points (at merge): the internal functions of both algorithms, `sign_with_rnd`, `signer_with_rnd` and `sign_iteration` exist only under `testing-interfaces`.
- Seed import and the pairwise test (at merge): seed import runs it, and a failure enters the error state, because the module computed both halves of the pair. IG 10.3.A requires no test here, and the answer to Open risks R1 and R2 cannot require less.
- Import of an expanded decapsulation key (at merge): it runs one round trip as validation and refuses with `InvalidInput` without the error state, because the Section 7.3 checks cannot show that the `ek` inside `dk` belongs to its secret vector, so a mismatch is the caller's data.
- Import of an expanded signing key (at merge): validated by range checks and by computing `t0` and `tr` again, refused with `InvalidInput`; then the pairwise test, whose failure enters the error state, because after that validation only the module can be at fault.
- No export of an expanded private key (at merge): a key object never yields its private key. A caller that stores a key stores the seed. A caller that needs the expanded form of a key the module generated cannot get it from the module.
- The 24 C functions of earlier ABI numbers (at merge): all refuse until ABI 5. Eighteen pass a private key across the interface as bytes or sign deterministically, and a working one would keep that among the module's services. The other six, encapsulation and verification, take public inputs only, but they take them as pointers with no length, which the ruling on lengths in C does not allow, and they check an encapsulation key's bytes on every call. A program that needs them moves to the key-object functions under the same ABI number.
- Wrappers of the retired functions (at merge): none. `oxicrypt` wraps the 81 functions of The C interface only and has no method over a retired function, because a wrapper that can only return an error is no service.
- Lengths in C (at merge): every buffer has a length or a capacity, because the ciphertext check of FIPS 203 Section 7.3 and the length checks of FIPS 204 Section 6.3 are checks of a length, and a fixed-size pointer gives the module none to check.
- Verification results (at merge): a public key or a signature of the wrong length is the mismatch result, because FIPS 204 Section 3.6.2 says an implementation that accepts such an input "shall return false". Every rejected signature is that one result, a malformed hint included, so a caller has one verdict to handle. A context longer than 255 bytes is `InvalidInput`, the error of FIPS 204 Algorithm 3.
- Self-tests and the profile (at merge): every parameter set is tested under every profile, which includes every set the profile allows.
- `parallel` (at merge): `oxicrypt-ml-kem` has none, because key generation measured slower with it on all three parameter sets. `oxicrypt-ml-dsa` has it, where it measured 1.22 to 2.07 times faster, outside the validated configuration.
- Key-check functions in C (at merge): `check_encapsulation_key` and `check_decapsulation_key` have no C function. A C caller's keys are checked when their handles are built.
- A signer and its key (at merge): a signer holds no private key, and `finish` takes the key again and compares `tr`, so that no second copy of a private key exists.
- Handle types (at merge): one per parameter set and role, as for RSA, so that a C compiler refuses a key of another parameter set.
- Secret-dependent code in signing (at merge): the norm checks, centring and hint computation are independent of secret values. The loop's iteration count and `SampleInBall` are not, and are named as not constant time.
- Public-key object for ML-DSA verification (at merge): none, as ruled for ECDSA and RSA. A `Verifier` holds the public key for one signature.

## Open risks

| # | Risk | Probe that settles it |
|---|---|---|
| R1 | The stored-seed paragraph of IG 10.3.A may cover only a seed that stays in the module, and not one that is exported and imported again. | A laboratory's answer. The design runs the pairwise test at seed import either way. |
| R2 | Import of a seed may count as key generation and not as import of a key. | A laboratory's answer. If it is key generation, the service row and its claim change, and the code does not. |
| R3 | The seeds `d`, `z` and `ξ` may need SSP rows of their own, and no guidance says how an ML-DSA public key is listed. | A laboratory's answer, before the Security Policy's SSP table is final. |
| R4 | IG D.A and IG D.S differ on how AS09.10 is listed for a KEM. | A laboratory's answer. |
| R5 | IG D.B has no strength column for ML-DSA. | A laboratory's answer, or a revision of IG D.B. |
| R6 | The CMVP's key-generation guidance quotes older wording of IG D.H than the IG has. | A laboratory's answer on which wording binds key generation here. |
| R7 | Constant-time code with a published timing measurement may make Section 7.12 apply to the whole module. | A laboratory's answer. The design already makes its claim under Section 7.12. |
| R8 | The power-up time of the self-tests over all parameter sets is an estimate. | `cargo bench -p oxicrypt-bench --bench power_up` on the code that has them, written to `docs/power-up-performance.md` and to Numbers. |
| R9 | The conditions of a timing measurement (processor pinning, frequency governor, run length) are not fixed for any family, so two runs of a target can differ. | A ruling on the conditions, then one run of each target under them. |
| R10 | The text of TE10.35.02, the pairwise test for signatures, is in ISO/IEC 24759, which the standards library does not hold. The form of the ML-DSA pairwise test follows IG 10.3.A alone. | Reading TE10.35.02 against the pairwise test of Interfaces. |
| R11 | A type outside the workspace that names the hidden marker of the `Rbg` trait can implement it and choose the values a key is made from. `prd/drbg.md` rules that the compiler cannot prevent this and that a service fed by such a type is not approved. | The sentence of the Security Policy that says so, which `prd/drbg.md` requires. |
| R12 | Half the pairwise failures this document sends to the error state come from import, where a caller's key is involved. A key that passes full validation and fails the test is assumed to be a module fault. | A search for an expanded ML-DSA key that passes the validation of Interfaces and fails sign-then-verify, by the fuzz target. |

## Out of scope

- Hybrid key establishment with ML-KEM: a hybrid needs all five conditions of IG D.S and gets its own document (Rulings).
- HashML-DSA and signing or verifying from a message representative computed outside the module (Rulings).
- Deterministic signing as a service (Rulings).
- New vectorised arithmetic for either algorithm (Rulings).
- Export of an expanded private key (Rulings).
- Key confirmation, which the module does not offer, so SP 800-227 RS7, RS9 and RS11 do not apply.
- A validated public-key object for ML-DSA verification (Rulings).
- SLH-DSA and Diffie-Hellman, which have their own documents.
- The marker of the `Rbg` trait, which `prd/drbg.md` rules on (Open risks R11).
- Removal of the 24 deprecated C functions, which is the ABI 5 cutover of `ROADMAP.md`.
