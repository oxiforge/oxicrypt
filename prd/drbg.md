# The module generates random bits from DRBGs it seeds itself

Status: approved, with its acceptance criteria in `ISA.md`, by the merge of the pull request that adds this file.

This is the specification of the DRBG family: the nine SP 800-90A generators, the path that seeds them, the `Rbg` trait other services draw through, and the C and Rust interfaces to them. It was first approved as `prd/drbg-seeding.md`, and earlier PRDs cite it under that name.

## Terms

- **DRBG.** A deterministic random bit generator of SP 800-90A Rev. 1. The module has nine: HMAC_DRBG and Hash_DRBG with SHA-256, SHA-384 and SHA-512, and CTR_DRBG with AES-128, AES-192 and AES-256.
- **Instantiate, reseed, generate, uninstantiate.** The SP 800-90A functions that create a DRBG's state from entropy, refresh it, draw output from it, and destroy it.
- **Personalization string, additional input.** Optional caller bytes mixed into the state at instantiate, and at reseed or generate. Neither is counted as entropy.
- **Derivation function.** The function of SP 800-90A §10.3.2 that condenses CTR_DRBG's inputs into a seed. `df` means CTR_DRBG with it, `no_df` CTR_DRBG without it.
- **Seed path.** The one place in `oxicrypt-drbg` that entropy input and nonces come from. It has two branches, below.
- **Jitter source.** The SP 800-90B entropy source in `oxicrypt-entropy`, inside the cryptographic boundary. It measures variation in CPU execution time.
- **Operating system generator.** `getrandom` on Linux and Android, `getentropy` on macOS, `ProcessPrng` on Windows.
- **Environment row.** An entry in the table in `seed_table.rs`: an architecture, an operating system, a timer and the min-entropy claimed for each sample there.
- **ESV certificate.** NIST's validation certificate for an entropy source on named operational environments.
- **Error state.** The module state entered when a self-test or the entropy source fails. It is terminal: every service refuses until the process restarts.
- **Approved-service gate.** The two checks every approved function makes before it does anything: the module is operational, and the active algorithm profile admits the service. In the Rust DRBGs the profile is checked at instantiate and reseed, and generate checks the module state alone, because the profile cannot change after initialisation.
- **Typed handles.** The nine C handle types such as `OxiHmacDrbgSha256`, one per DRBG. `OxiDrbg` is the general handle that holds any of the nine.
- **Testing interface.** A function compiled only under the default-off feature `testing-interfaces`, for the CAVP tests that must supply their own entropy.

## Review scope

- `crates/oxicrypt-drbg`
- `crates/oxicrypt-platform`
- `crates/oxicrypt-ffi/src/rbg.rs`
- `crates/oxicrypt-ffi/src/drbg.rs`
- `crates/oxicrypt-ffi/include/oxicrypt.h`: `oxi_hmac_drbg_*`, `oxi_hash_drbg_*`, `oxi_ctr_drbg_*`, `oxi_drbg_*`, `oxi_entropy_on_demand_test`
- `crates/oxicrypt-module/src/lib.rs`: `fill`, `strength_bits`
- `oxicrypt/src/ops.rs`: `drbg`, `instantiate`, `reseed`, `generate`, `strength_bits`, `entropy_on_demand_test`

## Standards

| Design call | Document and clause | Verbatim quote | What it decides |
|---|---|---|---|
| The module collects its own entropy | `NIST.FIPS-140-3-IG` 9.3.A 3(a) | "The module shall not rely on a component outside of the cryptographic boundary of the module, or on an operator of the module, to access the entropy source’s GetEntropy() interface and obtain entropy data and deliver this entropy data to the module." | No production function takes entropy from a caller. The forms that do are testing interfaces. |
| A tested environment draws only from a certified source | `NIST.FIPS-140-3-IG` 9.3.A, Additional Comment 9 | "If the entropy source used by the module to claim available entropy is located within the TOEPP of the module (or physical perimeter / cryptographic boundary for a hardware module), ESV is required, and the module shall directly access the entropy source’s GetEntropy() interface." | The operating system generator has no ESV certificate, so an environment seeded by it is never listed as tested. |
| A failed timer on a matching environment is an entropy failure | `NIST.FIPS-140-3-IG` 9.3.A 1(b) | "A software, firmware, or hybrid module that contains an approved DRBG, that is seeded exclusively from one or more known entropy sources, located within the TOEPP" | The seed path does not change to the operating system generator on an environment that has a row. The module enters its error state. |
| Other environments run without an entropy claim | `NIST.FIPS-140-3-IG` 9.3.A, Additional Comment 2 | "when running a module on such an … untested platform the “No assurance of the minimum strength of generated SSPs (e.g., keys)” caveat applies regardless of what caveat, if any, is applicable to the original validation." | An environment with no row is a port. The module runs there, seeded by the operating system, and the Security Policy carries the caveat. |
| An empty input is a Null input, CTR_DRBG | `NIST.SP.800-90Ar1` 10.2.1.5.2 | "If (additional_input ≠ Null), then … (Key, V) = CTR_DRBG_Update (additional_input, Key, V)." | Additional input of length zero and no additional input give the same output, through every interface. |
| An empty input is a Null input, Hash_DRBG | `NIST.SP.800-90Ar1` 10.1.1.4 | "Note that the length of the additional_input string may be zero. … If (additional_input ≠ Null), then do" | As above. |
| An empty input is a Null input, HMAC_DRBG | `NIST.SP.800-90Ar1` 10.1.2.2 | "If (provided_data = Null), then return K and V." | As above. |
| Input lengths are checked before the reseed | `NIST.SP.800-90Ar1` 9.3.1 | "If the length of the additional_input > max_additional_input_length, then return (ERROR_FLAG, Null)." | An over-long additional input is refused before any entropy is drawn or any state changes. |
| The automatic reseed uses the caller's additional input | `NIST.SP.800-90Ar1` 9.3.2 | "The reseed function is called; any additional_input provided by the consuming application in the generate request is used during reseeding." | The input goes to the reseed, and the generate that follows runs with none. |
| Output limit between reseeds | `NIST.SP.800-90C` 5.3 | "The DRBG shall be reseeded before generating output if the DRBG has produced 217 or more bits of output since instantiation or the last reseeding process." | Each instance counts its output bits and reseeds itself once it has produced 2^17, which the text library prints flat, as 217. The rule is the one for RBG2, the SP 800-90C construction this design fits: a DRBG and its entropy source inside one boundary. Nothing requires it before May 20, 2028. |
| A request that crosses the limit completes | `NIST.SP.800-90C` 5.2.3 | "A request does not need to be interrupted if that output threshold is exceeded while completing a DRBG_Generate_request." | The check is made once, before generation. The 2^19-bit request limit stays. |
| Entropy at instantiate and reseed | `NIST.SP.800-90C` 5.3 | "For CTR_DRBG with a derivation function, Hash_DRBG, or HMAC_DRBG, a bitstring with at least 3s/2 bits of entropy shall be obtained from the entropy sources to instantiate the DRBG at a security strength of s bits. When reseeding is performed, a bitstring with at least s bits of entropy shall be obtained from the entropy source(s)." | Instantiate draws 256 bits and a 128-bit nonce, and reseed draws 256 bits, for every DRBG. Both already hold. |
| A failed instantiate leaves nothing usable | `NIST.SP.800-90Ar1` 9.1 | "If any status other than SUCCESS is returned, either no state_handle or an invalid state_handle shall be returned to the consuming application." | After a failed re-instantiate a C handle is uninstantiated. It never goes on using the earlier state. |
| CTR_DRBG is offered only with the derivation function | `NIST.SP.800-90Ar1` 10.2.1.5.1 | "This method of generating bits is used when a derivation function is not used by an implementation." | Every production instance is instantiated with the derivation function, so `generate_no_df` becomes a testing interface. |
| What the self-tests cover | `NIST.FIPS-140-3-IG` 10.3.A, Resolution, item 6 | "if the module implements an approved DRBG (SP 800-90A), then CASTs are required and shall be performed as specified in SP 800-90A Section 11.3." | SP 800-90A §11.3 sets the content of the DRBG self-tests. |
| Personalization string in the self-tests | `NIST.SP.800-90Ar1` 11.3.2 | "A representative fixed value and length of the entropy_input, nonce and personalization_string (if supported) shall be used" | Each DRBG's instantiate self-test uses a non-empty personalization string. |
| Additional input in the generate self-test | `NIST.SP.800-90Ar1` 11.3.3 | "a representative fixed value and length for the requested_number_of_bits and additional_input (if supported) shall be used." | Each DRBG's generate self-test uses non-empty additional input. |
| Additional input in the reseed self-test | `NIST.SP.800-90Ar1` 11.3.4 | "A representative value of the entropy_input and additional_input (if supported) shall be used" | Each DRBG's reseed self-test uses non-empty additional input. |
| Error paths in the self-tests | `NIST.SP.800-90Ar1` 11.3 | "The testing of the error handling capability is not required during the conduct of health tests. However, errors encountered during health testing shall be handled as discussed in Section 11.4.2." | The three error-path checks are extra assurance. The documentation states both sentences. |
| Only DRBG code changes DRBG state | `NIST.FIPS-140-3-IG` D.L, Additional Requirement 1 | "the DRBG internal state is contained within the DRBG mechanism boundary and shall not be accessed by non-DRBG functions or other instantiations of that or other DRBGs." | `debug_force_reseed_ceiling`, which overwrites the reseed counter, stops being public. |
| Which values are critical security parameters | `NIST.FIPS-140-3-IG` D.L | "the entropy input string and the seed shall be considered CSPs for all the DRBG mechanisms." | Entropy input, nonce, seed, and `Key`, `V` and `C` are zeroized once used, and at uninstantiate and drop. |
| Output stops when the module fails | `ISO.IEC.19790-2012` 7.3.3 b) | "All data output via the “data output” interface shall [03.07] be inhibited while performing manual entry, pre-operational self-tests, software/firmware loading and zeroisation; or when the cryptographic module is in an error state." | The Rust DRBGs read the module state again after the last computation, not only before the first, and zeroize `out` if the module has failed. The C functions read it again immediately before the copy to the caller. |
| Key generation draws from the module's own DRBG | `NIST.SP.800-133r2` 3.2 | "Any random value required by the key-generating module shall be generated within that module" | From C, a key generation function accepts only the module's nine DRBGs, by the handle type. From Rust, the `Rbg` trait is reserved to the workspace and the Security Policy states that only those nine are approved. |

## Problem

The DRBGs meet SP 800-90A in their core algorithms. A review of every function against SP 800-90A, SP 800-90C and the Implementation Guidance (IG) found these departures:

1. **Empty additional input changes the output.** With a pointer that is not NULL and a length of zero, the nine typed `_generate` functions process the empty string as if it were input. `oxi_drbg_generate` treats it as absent. The two interfaces give different output from the same state, and the typed output is not what SP 800-90A specifies.
2. **The automatic reseed leaves out the caller's additional input,** and the length check runs after the reseed instead of before it.
3. **The power-up self-tests never use a personalization string or additional input,** although every DRBG accepts both.
4. **On an environment with a row, a timer that fails its check moves seeding to the operating system generator.** The call succeeds and only the reported path differs.
5. **`generate_no_df` is a public production function.** On an instance seeded with the derivation function it accepts additional input without applying that function, which neither SP 800-90A variant specifies.
6. **`debug_force_reseed_ceiling` is public** and lets any Rust caller overwrite an instance's reseed counter.
7. **A failed re-instantiate of a C handle leaves the earlier state in use.**
8. **The typed C functions do not check for overlapping buffers,** and their NULL handling differs from that of `OxiDrbg`.
9. **The Rust `generate` reads the module state before it computes the output and not after.** A failure on another thread during the last hash or cipher call goes unseen. The C functions do check again.
10. **Any Rust type can implement `Rbg`** and state its own strength, and the key generation functions believe it. The Security Policy lists the crates' public Rust functions as part of the module's interface.
11. **Copies of secret state are left behind** in three places: `instantiate_from_module` returns the keyed instance by value, every draw moves the jitter source's state out of its cell and back, and a forked child abandons its copy of the parent's entropy state.
12. **The Rust DRBG types do not detect a fork.** Parent and child then generate the same output from an inherited instance. The C handles do detect it.
13. **An instance reseeds after 2^48 requests.** SP 800-90C sets the limit at 2^17 bits. IG D.U makes SP 800-90C conformance a condition of new submissions from May 20, 2028.

## User outcomes

1. **A C or Rust caller** gets random bits without handling entropy: construct, instantiate, generate. No production function accepts an entropy input.
2. **A caller that passes an empty additional input** gets the output SP 800-90A specifies, the same through every interface.
3. **A long-running caller** never sees "reseed required". The instance reseeds itself, and a caller meets only `Busy`, which means retry, or an entropy failure.
4. **A caller on an environment with a row whose timer is unfit** gets an entropy failure and a module in its error state, never seed material from a source the claim does not cover.
5. **An operator** can read which seed path the process took, from `oxi selftest` or `oxi_entropy_on_demand_test`. The wording does not say that the machine itself was assessed.
6. **An existing C program that uses the typed handles** keeps working on ABI 4, and the header tells it to move to `OxiDrbg` before ABI 5. The raw-key ECDH key generators are the exception: `prd/ecdh-ecdsa.md` makes them refuse.

## Interfaces

### The `Rbg` trait and its errors

`oxicrypt_module::Rbg` is how every service that needs random bits takes them.

```rust
pub trait Rbg {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RbgError>;
    fn strength_bits(&self) -> u32;
}

pub enum RbgError {
    Uninstantiated, ReseedRequired, RequestTooLong,
    EntropyUnavailable, NotOperational, Busy, OutputRejected,
}
```

- `fill` draws with no additional input, and on error `out` is zeroized. On CTR_DRBG it is `generate_df`.
- `strength_bits` is 256 for HMAC_DRBG and Hash_DRBG, and the AES key length in bits for CTR_DRBG.
- The trait is reserved to this workspace: it requires a marker trait that is hidden from the documentation and whose name says that an implementation outside the workspace is not approved. This stops an implementation written in good faith. It does not stop one that names the marker on purpose, and the compiler cannot: `oxicrypt-drbg` depends on the crates that draw through the trait, so the trait and its implementations cannot share a crate. The Security Policy covers that case by stating that a service fed by any other implementation is not approved. The nine DRBG types implement it, and so do `DrbgKind` behind the C handle and deterministic types used only by tests: under `cfg(test)`, under `fault-injection`, or in a crate's `tests/` directory. The `aes_gcm` example, which defines a counter that claims 256 bits because `oxicrypt-aes` cannot depend on `oxicrypt-drbg`, moves to `oxicrypt-drbg` and uses a real DRBG. `HmacAlg`, `HashAlg` and `CipherFactory`, the traits the DRBG types are built over, are fully sealed by a private supertrait, because every implementation is in `oxicrypt-drbg` itself.
- `oxicrypt_drbg::rbg_error` maps every `DrbgError` to an `RbgError` with no wildcard arm: `Uninstantiated`, `ReseedRequired` and `RequestTooLong` to themselves; `Module(Error::Rbg(e))` to `e`; any other `Module` error to `NotOperational`; `InputTooLong`, `InvalidSeedLength` and `EntropyInputTooShort` to `RequestTooLong`. `fill` cannot cause the last three.
- `Error::Rbg(e)` prints `random bit generator: ` followed by `uninstantiated`, `reseed required`, `request too long`, `entropy unavailable`, `not operational`, `busy` or `output rejected`. `RbgError` prints the same words alone. `Error::RbgTooWeak` prints `random bit generator strength below the requirement`.

### The DRBG types, in `oxicrypt-drbg`

| Function | Contract |
|---|---|
| `new()` | An uninstantiated instance. |
| `instantiate_from_module(&mut self, personalization) -> Result<(), Error>` | Checks the approved-service gate, then the length; a refusal there changes nothing. Then zeroizes any earlier state, draws 32 bytes of entropy input and a 16-byte nonce in two 32-byte requests, and builds the state in place. Any failure after that point zeroizes the state again and leaves the instance uninstantiated. Today it returns the keyed instance by value, which can leave a copy on the stack. |
| `reseed_from_module(&mut self, additional) -> Result<(), Error>` | The same checks, then a 32-byte draw. |
| `generate(&mut self, additional: Option<&[u8]>, out)`; `generate_df` on CTR_DRBG | Draws `out`. `Some(&[])` and `None` are the same call. |
| `uninstantiate(&mut self)` | Zeroizes the state. |

**Generate, in order:** module operational; instance instantiated; request length; additional-input length against `MAX_MODULE_ADDITIONAL_INPUT`; automatic reseed if due; the generate algorithm; the module state read again after the last computation and before success is returned. Any error zeroizes `out`, a state change found by that last check included.

**Automatic reseed.** An instance seeded by the module reseeds before it generates when it has produced 2^17 bits or more since it was last seeded, or when its reseed counter has reached 2^48. The reseed takes the caller's additional input, and the generate that follows takes none. If the draw returns `Busy`, so does the generate, and the state is unchanged. The instance never continues past the limit.

**Fork.** An instance seeded by the module records the process id. In another process, `generate`, `fill` and `reseed_from_module` zeroize the inherited state and return `Uninstantiated`. `instantiate_from_module` makes the instance usable again.

**Testing interfaces.** `instantiate`, `reseed` and `generate_pr` on HMAC_DRBG and Hash_DRBG, and `instantiate_no_df`, `instantiate_df`, `reseed_no_df`, `reseed_df`, `generate_no_df`, `generate_no_df_pr` and `generate_df_pr` on CTR_DRBG. `generate_no_df` joins the list with this change. `debug_force_reseed_ceiling` becomes private to the crate.

**Power-up self-tests.** For each of the nine DRBGs, one known-answer test instantiates with a personalization string and generates with additional input, and a second instantiates with a personalization string, reseeds with additional input and generates. Both take their vectors from the CAVP files under `vendor/nist/cavp-drbg`, which hold vectors with both inputs for all nine. The three `no_df` self-tests leave the power-up set with the function they cover. The three error-path checks stay.

### The seed path

The path is decided once per process, at the first draw, under one lock.

| Environment | Source | Label |
|---|---|---|
| A row matches the architecture and operating system | jitter source, at the row's claimed min-entropy | `jitter source, environment row OE-1; assurance only on the tested machine` |
| No row matches | operating system generator | `operating-system generator (untested operational environment, IG 9.3.A AC2)` |

- The table has one row, `OE-1`: x86_64, Linux, raw CPU counter, 1/2 bit of min-entropy per sample. It must equal the table in the Security Policy, which a test compares. No row may claim less than 1/2.
- A row names a class of machines. The module cannot tell the tested machine from another of the same class, so the label does not say that it can, and the reported path reads `environment-row`, not `assessed`.
- A timer that fails its adequacy check on a matching environment is an entropy failure. The label that ended `timer adequacy not met` is removed.
- Adding an environment is one row and its Security Policy entry. Adding a source is a `NoiseSource` in `oxicrypt-entropy`, a `SourceKind` variant, a `SeedSource` implementation and its rows.
- On the jitter path each 32-byte request is one conditioned block of 640 health-tested samples. Start-up draws and discards 1,024 samples first.
- `entropy_on_demand_test()` runs the jitter source's on-demand health tests. On the operating system path it makes one 32-byte draw, which is not a health test, and its documentation says so.
- The state lives in `oxicrypt_platform::SpinCell`. Its lock gives up after 2^24 iterations and returns `Busy`. Draws use the state where it lies in the cell and never move it out. At its first use of the seed path, a forked child detects the changed process id, overwrites the cell's whole storage with zeros without running the parent's destructors, and builds its own state. A child that never draws keeps its copy until it exits.

### The platform crate, `oxicrypt-platform`

`os_random(out)`, `process_id()` and `SpinCell<T>` with its guard. `os_random` continues after a short return, retries after an interrupted call, and zeroizes `out` on failure. It makes the `getrandom` system call directly on Linux and Android, calls `getentropy` in pieces of at most 256 bytes on macOS, and calls `ProcessPrng` on Windows.

### The C interface

**The general handle.** Nine constructors, `oxi_{hmac,hash}_drbg_{sha256,sha384,sha512}_new_rbg` and `oxi_ctr_drbg_{aes128,aes192,aes256}_new_rbg`, then `oxi_drbg_instantiate`, `oxi_drbg_reseed`, `oxi_drbg_generate`, `oxi_drbg_strength_bits` and `oxi_drbg_free`. Their signatures do not change. Calls on one handle from several threads are safe, except `oxi_drbg_free`: one proceeds and the others receive `Busy`.

**The typed handles.** Five functions for each of nine types: `_new`, `_instantiate_from_module`, `_reseed_from_module`, `_generate` (`_generate_df` on CTR_DRBG) and `_free`. All 45 are deprecated in the header, name their `OxiDrbg` replacement, and are removed at ABI 5. Until then they make the same pointer, length and overlap checks as `OxiDrbg`, with the same codes. The caller must not use one typed handle from two threads at once.

Sixteen other C functions take an `OxiHmacDrbgSha256`: four for ECDSA, two for ECDH, one for DH, and nine for RSA (key generation, PSS signing and OAEP encryption). Each gains a form that takes `OxiDrbg` in the review of its own family, before ABI 5. No function outside this family takes any of the other eight typed handles.

**Constructors and free** are not services and have no gate. All eighteen constructors return `NullPointer = 10` for a NULL `out` and `Internal = 255` when memory runs out, with `*out` untouched. The typed constructors abort the process today in the second case. Free accepts NULL and does nothing, returns no value, works in every module state, and needs exclusive use of the handle.

**Order of checks** for instantiate, reseed, generate and `oxi_drbg_strength_bits`. Other families adopt it by reference.

1. A required pointer that is NULL returns `NullPointer = 10`. An optional pointer that is NULL with a non-zero length, a length above `isize::MAX`, a range that passes the end of the address space, or an overlap between an output or the handle and any other range returns `InvalidInput = 5`.
2. The module is operational, or `NotOperational = 1`.
3. The profile admits the service, or `AlgorithmRestricted = 6`.
4. The handle belongs to this process, or `InvalidInput = 5`. `oxi_drbg_instantiate` and the typed `_instantiate_from_module` accept an inherited handle. They check the personalization length first and take the handle over only when step 7 begins.
5. No other call holds the handle, or `Busy = 32` (`OxiDrbg` only).
6. The inputs are valid for the operation, or `InvalidInput = 5`, and then the DRBG is strong enough for it, or `RbgTooWeak = 31`.
7. The operation: `Uninstantiated = 8`, `OutputTooLong = 12`, `Busy = 32` or `EntropyUnavailable = 33`. `ReseedRequired = 9` never occurs.

Output is staged in a module buffer and copied to the caller only on success, after the module state is read again.

**A failed `oxi_drbg_instantiate` or `_instantiate_from_module`** that reached step 7 leaves the handle uninstantiated, with its recorded process id set to 0, so generate, reseed and `oxi_drbg_strength_bits` all return `8` while the module is operational. That holds for a handle inherited across a fork too. After `Busy` the caller can instantiate again. After `EntropyUnavailable` the module is in its error state, so every later call returns `1` until the process restarts. A refusal at steps 1 to 6 changes nothing.

### The `oxicrypt` crate

`Module::drbg(DrbgKind) -> Result<Drbg, Error>` covers the nine constructors. `Drbg` has `instantiate`, `reseed`, `generate` and `strength_bits`, and frees the handle when dropped. `generate` passes every request to the library, which checks it in the order above. Today it refuses an over-long request itself, before the library has checked the module state. `Module::entropy_on_demand_test` returns the label. `Drbg` is the Rust counterpart of the typed handles as well: it reaches the same nine DRBGs and the same four operations.

## States and transitions

| State | Event | Result |
|---|---|---|
| Module not operational | any DRBG call | `NotOperational`; the entropy source is not touched |
| Seed path undecided | first draw, a row matches | the jitter source is built, checked and started; then the draw |
| Seed path undecided | first draw, no row matches | operating system path; then the draw |
| Seed path undecided | first draw, a row matches and its timer fails | error state; `EntropyUnavailable` |
| Seed path decided | a health test, conditioner test, timer read or operating system call fails | error state; `EntropyUnavailable`; every later call on every service returns `NotOperational` |
| Handle uninstantiated | reseed or generate | `Uninstantiated` |
| Handle instantiated | generate, limit not reached | output |
| Handle instantiated | generate, 2^17 bits or 2^48 requests reached | reseed, then output |
| Handle instantiated | instantiate succeeds | new state, the old one zeroized |
| Handle instantiated | the draw of an instantiate returns `Busy` | uninstantiated; the caller may instantiate again |
| Handle instantiated | the draw of an instantiate fails | uninstantiated, and the module is in its error state |
| `OxiDrbg` held by a call | a second call | `Busy`; nothing changes |
| Process forked | child calls reseed or generate on an inherited handle | `InvalidInput` |
| Process forked | child calls generate or reseed on an inherited Rust instance | `Uninstantiated`; the inherited state is zeroized |
| Process forked | child calls `oxi_drbg_instantiate` or a typed `_instantiate_from_module` on an inherited handle | the parent's state is zeroized in the child's copy, then a fresh instantiate |

## Failure paths

| Failure | Caller's data | Result |
|---|---|---|
| Entropy source construction, start-up or health test fails | output zeroized in Rust, untouched in C | error state; `EntropyUnavailable` / `33` |
| Timer unfit on a matching environment | as above | error state; `EntropyUnavailable` / `33` |
| Operating system generator fails | as above; bytes already drawn zeroized | error state; `EntropyUnavailable` / `33` |
| Second draw of an instantiate fails | first draw zeroized; no instance | as its cause |
| Seed path lock not obtained in 2^24 iterations | output zeroized in Rust, untouched in C | `Busy` / `32`; nothing drawn, no error state |
| Personalization or additional input too long | output zeroized in Rust, untouched in C | `InvalidInput` / `5` before any draw; Rust `generate` returns `DrbgError::InputTooLong` |
| Request over 65,536 bytes | output zeroized in Rust, untouched in C | `RequestTooLong` / `12` |
| Module fails while a generate runs | output zeroized in Rust, untouched in C | `NotOperational` / `1` |
| Out of memory in a constructor | `*out` untouched | `Internal = 255` |

## Numbers

| Number | Value | Derivation | Load it is sized for |
|---|---|---|---|
| Entropy input at instantiate and reseed | 32 bytes | SP 800-90A Rev. 1 Tables 2 and 3, 256-bit strength | every DRBG, the weaker CTR_DRBGs included |
| Nonce | 16 bytes | SP 800-90A Rev. 1 §8.6.7(a), half of 256 bits | every instantiate |
| Request limit | 65,536 bytes | 2^19 bits, SP 800-90A Rev. 1 Tables 2 and 3 | one generate call |
| Output between reseeds | 16,384 bytes | 2^17 bits, SP 800-90C §5.3 item 6 | one instance; a single request may cross it |
| Reseed interval in requests | 2^48 | SP 800-90A Rev. 1 Tables 2 and 3 | requests too short to reach the output limit, zero-length ones included |
| Personalization limit | 720 bytes; 144 for CTR_DRBG | input buffers of 768 and 192 bytes less the 48 drawn | one instantiate |
| Additional-input limit | 736 HMAC_DRBG; 680 Hash_DRBG SHA-256; 624 Hash_DRBG SHA-384 and SHA-512; 160 CTR_DRBG | what a reseed can hold beside its 32-byte draw | reseed and generate alike |
| Samples per conditioned block | 640 | (256 + 64) bits at 1/2 bit per sample, IG D.K Resolution 19 | one 32-byte draw |
| Time per conditioned block | 1.56 ms, steady state on a virtual machine | measured, `docs/entropy-performance.md`; a single block from a cold start on the tested machine is not measured and should be expected to take longer (R1) | one automatic reseed on the jitter path |
| Throughput budget | within 5 percent of today's, the added reseed draws excluded | chosen, to catch an unintended cost | a 65,536-byte generate on the operating system path |
| First instantiate on the jitter path | 6.3 ms median of 20 | measured, `docs/entropy-performance.md` | one process start |
| Lock bound | 2^24 iterations, 252 to 773 ms | measured; at least 16 times the longest draw | 16 threads instantiating at once |

## Platform behaviour relied on

| Behaviour | Confirmed by |
|---|---|
| `getrandom` with flags 0 fills from the kernel generator and blocks until it is initialised (Linux 3.17 or later) | Linux `getrandom(2)`. A caller early in boot can block. |
| `getentropy` accepts at most 256 bytes per call (macOS) | macOS `getentropy(2)`, and the macOS jobs of the latency workflow |
| `ProcessPrng` is exported by `bcryptprimitives.dll` on Windows 10 and later | the Windows job of the latency workflow |
| `getpid` differs between a parent and its living child in one process-id namespace | POSIX `fork`. It can be equal across namespaces, which the header and the Security Policy state. |
| The raw counter passes the timer check on the tested machine | `docs/entropy-performance.md`, path `assessed` in all 20 processes |
| `SpinCell` has no data race or aliasing fault | the `miri` job, tests `spincell_*` |

## Parity with the existing surface

The last column says what this change does with each function. "Test-only" functions compile only under `test`, `testing-interfaces` or `fault-injection`.

| Function | Pointer and length checks | Ranges disjoint | Approved-service gate first | Input bounds before any draw or state change | Empty input is Null | State re-checked before output | Output zeroized or untouched on failure | Intermediates zeroized | No secret by value | Error order documented | Rust counterpart | Disposition |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `new` (the nine DRBG types) | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | Y | n/a | n/a | consistent |
| `instantiate_from_module` (the nine DRBG types) | n/a | n/a | Y | Y | Y | n/a | Y | Y | N | Y | n/a | in scope |
| `reseed_from_module` (the nine DRBG types) | n/a | n/a | Y | Y | Y | n/a | Y | Y | Y | Y | n/a | consistent |
| `generate` (HMAC_DRBG, Hash_DRBG), `generate_df`, `generate_no_df` (CTR_DRBG) | n/a | n/a | Y | N | N | N | Y | Y | Y | N | n/a | in scope |
| `uninstantiate` (the nine DRBG types) | n/a | n/a | n/a | n/a | n/a | n/a | n/a | Y | Y | n/a | n/a | consistent |
| `debug_force_reseed_ceiling` (the nine DRBG types) | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | Y | n/a | n/a | becomes private to the crate |
| `rbg_error` | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | Y | n/a | n/a | consistent |
| `run_ctr_drbg_health`, `run_hash_drbg_health`, `run_hmac_drbg_health` | n/a | n/a | Y | n/a | n/a | n/a | n/a | Y | Y | n/a | n/a | consistent |
| `entropy_on_demand_test` (`oxicrypt-drbg`) | n/a | n/a | Y | n/a | n/a | n/a | n/a | Y | Y | Y | n/a | consistent |
| `seed_path_label` | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | Y | n/a | n/a | consistent |
| `instantiate` (HMAC_DRBG, Hash_DRBG), `instantiate_df` (CTR_DRBG) | n/a | n/a | Y | N | Y | n/a | Y | Y | Y | Y | n/a | out of scope: testing interface |
| `instantiate_no_df` (CTR_DRBG) | n/a | n/a | Y | N | n/a | n/a | Y | Y | Y | N | n/a | out of scope: testing interface |
| `reseed` (HMAC_DRBG, Hash_DRBG), `reseed_df` (CTR_DRBG) | n/a | n/a | N | Y | Y | n/a | Y | Y | Y | Y | n/a | out of scope: testing interface |
| `reseed_no_df` (CTR_DRBG) | n/a | n/a | N | Y | n/a | n/a | Y | Y | Y | N | n/a | out of scope: testing interface |
| `generate_pr` (HMAC_DRBG, Hash_DRBG), `generate_df_pr`, `generate_no_df_pr` (CTR_DRBG) | n/a | n/a | N | Y | Y | Y | Y | Y | Y | N | n/a | out of scope: testing interface |
| `set_reseed_counter`, `set_reseed_output_bits`, `seed_path_labels`, `record_state_written`, `state_writes`, `os_draw_count`, `seed_cell_reset_was_zero`, `is_zeroized`, `fail_draw_after`, `DrawFailure`, `oxi_test_fail_next_draw_busy`, `oxi_test_fail_next_draw_entropy`, `clear_all`, `set_get_entropy`, `clear_get_entropy`, `draw_count`, `wiped_draw_count`, `unwiped_draw_count`, `construction_count`, `force_operating_system_path`, `force_assessed_path`, `force_timer_inadequate`, `hold_seed_cell`, `fail_next`, `park_before_output`, `release_parked`, `is_parked`, `corrupt_next_key_armed`, `slow_write_armed`, `set_corrupt_next_key`, `set_slow_write`, `arm_from_env`, `draw`, `poison_pipeline`, `new` (`FixedStream`) | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | Y | n/a | n/a | test-only |
| `process_id` | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | Y | n/a | n/a | consistent |
| `os_random` | n/a | n/a | n/a | n/a | n/a | n/a | Y | n/a | Y | Y | n/a | consistent |
| `new` (`SpinCell`) | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | Y | n/a | n/a | consistent |
| `lock` (`SpinCell`) | n/a | n/a | n/a | n/a | n/a | n/a | n/a | N | Y | Y | n/a | in scope |
| `with_bound`, `last_reset_was_zero`, `set_process_id_override`, `set_errno_override`, `set_os_random_result`, `fork_for_test`, `wait_for_child` | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | Y | n/a | n/a | test-only |
| `fill` (`Rbg`) | n/a | n/a | Y | Y | n/a | N | Y | Y | Y | N | n/a | in scope |
| `strength_bits` (`Rbg`) | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | Y | n/a | n/a | consistent |
| `oxi_hmac_drbg_sha256_new_rbg`, `oxi_hmac_drbg_sha384_new_rbg`, `oxi_hmac_drbg_sha512_new_rbg`, `oxi_hash_drbg_sha256_new_rbg`, `oxi_hash_drbg_sha384_new_rbg`, `oxi_hash_drbg_sha512_new_rbg`, `oxi_ctr_drbg_aes128_new_rbg`, `oxi_ctr_drbg_aes192_new_rbg`, `oxi_ctr_drbg_aes256_new_rbg` | Y | n/a | n/a | n/a | n/a | n/a | Y | n/a | Y | Y | Y | consistent |
| `oxi_drbg_instantiate` | Y | Y | Y | N | Y | n/a | Y | Y | Y | Y | Y | in scope |
| `oxi_drbg_reseed` | Y | Y | Y | Y | Y | n/a | Y | Y | Y | Y | Y | consistent |
| `oxi_drbg_generate` | Y | Y | Y | Y | Y | Y | Y | Y | Y | Y | Y | consistent |
| `oxi_drbg_strength_bits` | Y | Y | Y | n/a | n/a | Y | Y | n/a | Y | Y | Y | consistent |
| `oxi_drbg_free` | Y | n/a | n/a | n/a | n/a | n/a | n/a | Y | Y | n/a | Y | consistent |
| `oxi_entropy_on_demand_test` | Y | n/a | Y | n/a | n/a | n/a | Y | Y | Y | Y | Y | consistent |
| `oxi_hmac_drbg_sha256_new`, `oxi_hmac_drbg_sha384_new`, `oxi_hmac_drbg_sha512_new`, `oxi_hash_drbg_sha256_new`, `oxi_hash_drbg_sha384_new`, `oxi_hash_drbg_sha512_new`, `oxi_ctr_drbg_aes128_new`, `oxi_ctr_drbg_aes192_new`, `oxi_ctr_drbg_aes256_new` | Y | n/a | n/a | n/a | n/a | n/a | Y | n/a | Y | Y | N | out of scope: no Rust wrapper for a deprecated function |
| `oxi_hmac_drbg_sha256_free`, `oxi_hmac_drbg_sha384_free`, `oxi_hmac_drbg_sha512_free`, `oxi_hash_drbg_sha256_free`, `oxi_hash_drbg_sha384_free`, `oxi_hash_drbg_sha512_free`, `oxi_ctr_drbg_aes128_free`, `oxi_ctr_drbg_aes192_free`, `oxi_ctr_drbg_aes256_free` | Y | n/a | n/a | n/a | n/a | n/a | n/a | Y | Y | n/a | N | out of scope: no Rust wrapper for a deprecated function |
| `oxi_hmac_drbg_sha256_instantiate_from_module`, `oxi_hmac_drbg_sha384_instantiate_from_module`, `oxi_hmac_drbg_sha512_instantiate_from_module`, `oxi_hash_drbg_sha256_instantiate_from_module`, `oxi_hash_drbg_sha384_instantiate_from_module`, `oxi_hash_drbg_sha512_instantiate_from_module`, `oxi_ctr_drbg_aes128_instantiate_from_module`, `oxi_ctr_drbg_aes192_instantiate_from_module`, `oxi_ctr_drbg_aes256_instantiate_from_module` | Y | N | Y | Y | Y | n/a | Y | Y | Y | Y | N | in scope |
| `oxi_hmac_drbg_sha256_reseed_from_module`, `oxi_hmac_drbg_sha384_reseed_from_module`, `oxi_hmac_drbg_sha512_reseed_from_module`, `oxi_hash_drbg_sha256_reseed_from_module`, `oxi_hash_drbg_sha384_reseed_from_module`, `oxi_hash_drbg_sha512_reseed_from_module`, `oxi_ctr_drbg_aes128_reseed_from_module`, `oxi_ctr_drbg_aes192_reseed_from_module`, `oxi_ctr_drbg_aes256_reseed_from_module` | Y | N | Y | Y | Y | n/a | Y | Y | Y | Y | N | in scope |
| `oxi_hmac_drbg_sha256_generate`, `oxi_hmac_drbg_sha384_generate`, `oxi_hmac_drbg_sha512_generate`, `oxi_hash_drbg_sha256_generate`, `oxi_hash_drbg_sha384_generate`, `oxi_hash_drbg_sha512_generate`, `oxi_ctr_drbg_aes128_generate_df`, `oxi_ctr_drbg_aes192_generate_df`, `oxi_ctr_drbg_aes256_generate_df` | Y | N | Y | Y | N | Y | Y | Y | Y | Y | N | in scope |
| `drbg` (`Module`) | n/a | n/a | n/a | n/a | n/a | n/a | Y | n/a | Y | N | n/a | in scope |
| `instantiate` (`Drbg`) | n/a | n/a | Y | N | Y | n/a | Y | Y | Y | N | n/a | in scope |
| `reseed` (`Drbg`) | n/a | n/a | Y | Y | Y | n/a | Y | Y | Y | N | n/a | in scope |
| `generate` (`Drbg`) | n/a | n/a | N | Y | Y | Y | Y | Y | Y | N | n/a | in scope |
| `strength_bits` (`Drbg`) | n/a | n/a | Y | n/a | n/a | Y | Y | n/a | Y | N | n/a | in scope |
| `entropy_on_demand_test` (`Module`) | n/a | n/a | Y | n/a | n/a | n/a | Y | Y | Y | N | n/a | in scope |

## Memory safety and verification

| Check | Target | What it shows | Disposition |
|---|---|---|---|
| `SAFETY` comments | `rbg.rs`, `drbg.rs`, `oxicrypt-platform`, and the shared helpers `span`, `disjoint`, `input` and `slice_from_raw` | every `unsafe` block states why its contract holds; `clippy::undocumented_unsafe_blocks` reports none in these files | in scope |
| Kani | one shared range check, which replaces `overlaps` in `rbg.rs` and `disjoint` in `aes.rs`; `span`; the length check; `write_out` | the range check reports an overlap exactly when two ranges share a byte, for every pair of ranges `span` accepts; `span` accepts no range that wraps; `write_out` writes only the bytes it is given, for lengths up to 64 | in scope |
| Fuzzing | every `oxi_drbg_*`, `_new_rbg` and typed handle function | no crash, no access outside the buffers passed, and only the documented codes, over random sequences of calls, NULLs, lengths and overlaps | in scope |
| Miri | the unit tests of `rbg.rs` and `drbg.rs`, and `oxicrypt-platform` | no undefined behaviour on the paths they run; the tests that start a child process are skipped by name | in scope |

A Kani proof shows that a result is correct. It does not show that code runs in constant time.

## Comments

Every source file this change touches meets the **Comments** rules of `AGENTS.md` when the change lands, over the whole file and not only its changed lines. A comment that is none of the kinds those rules list is removed. A comment that claims a property is backed by a test that fails without it, says that the property is unproven, or is removed.

## Security Policy

- **Entropy (IG 9.3.A).** The tested operational environments are only those with an environment row and an ESV certificate for the source there. Every other environment is listed as a port, with the caveat of Additional Comment 2. Each draw requests at least 256 bits of entropy. The statement that the timer check tells the tested machine from a similar one is removed, and the tested machine's processor is named.
- **Seed path.** A timer failure on an environment with a row is an entropy failure.
- **DRBG services (SP 800-90A §11.1).** CTR_DRBG always uses the derivation function. Prediction resistance is not offered. Personalization strings and additional input are, with their limits. One security strength per type.
- **Reseeding.** Every instance reseeds after 2^17 bits of output. SP 800-90C conformance is not claimed.
- **Self-tests (IG 10.3.A item 6).** The DRBG self-tests with their personalization strings and additional input, the three error-path checks, and on-demand testing by restarting the module.
- **On-demand entropy test.** On the operating system path it makes one draw and is not a health test.
- **Service indicator (IG 2.4.C).** The return value `0` is the indicator for each DRBG service.
- **Random bit generators for other services.** A service that takes an `Rbg` is approved only when the generator is one of the module's nine DRBGs, seeded by the module. Its success with any other implementation is not an approved-service indicator.
- **Sensitive parameters (IG D.L).** Entropy input, nonce, seed, and `Key`, `V` and `C`, with when each is zeroized. The return of a free function is the implicit indicator of zeroization. The policy now says that ISO/IEC 19790 [09.28] does not apply at Level 1. It applies at every level, and Level 1 allows the operator to carry it out procedurally, so the policy states the procedure for copies the compiler leaves on the stack.
- **Fork.** The process-id check, and its limit across process-id namespaces.
- **IG D.J.** Citations move to D.K, because IG D.U withdraws D.J.

## Compatibility

`OXI_ABI_VERSION` stays 4. No C symbol is added, removed or changed in signature.

- The typed `_generate` functions give different output for an empty additional input passed with a non-NULL pointer.
- They return `5`, not `10`, for a NULL additional input with a non-zero length, and `10`, not `0`, for a NULL output with a zero length, as `oxi_drbg_generate` does.
- On an uninstantiated handle they return `5`, not `8`, for an over-long additional input.
- In Rust, `instantiate_from_module` takes `&mut self` and returns no instance.
- In Rust, an instance inherited across a fork returns `Uninstantiated`.
- `SeedPathReport::path` is `"environment-row"` where it was `"assessed"`.
- Every DRBG reseeds far more often. On the jitter path that costs up to one block, about 1.56 ms in steady state, for each 16 KiB, and one block for each request larger than that.
- A matching environment with an unfit timer fails where it used to run.
- After a re-instantiate that fails with `Busy`, a handle returns `8` until it is instantiated. After one that fails for lack of entropy, the module is in its error state and every call returns `1`.
- The seed path labels change.
- In Rust, code outside `oxicrypt-drbg` can no longer implement `HmacAlg`, `HashAlg` or `CipherFactory`, and an implementation of `Rbg` fails to compile unless it also implements the hidden marker.
- In Rust, `generate_no_df` moves behind `testing-interfaces`, `debug_force_reseed_ceiling` is no longer public, and `generate` accepts at most the additional input a reseed can hold.

`CHANGELOG.md` states each of these.

## Rulings

**What the documents leave open**

- Unfit timer on an environment with a row: the module enters its error state. The alternative, a second certified source to fall back to, does not exist.
- Reseed after 2^17 bits of output: adopted now, before SP 800-90C conformance is required, so that the limit is in the code the laboratory tests.
- `Rbg`: reserved by a hidden marker in this change, with the Security Policy statement for what the marker cannot stop, because the policy counts the crates' public Rust functions as the module's interface. `HmacAlg`, `HashAlg` and `CipherFactory` are fully sealed.
- `instantiate_from_module`: instantiates in place and returns no state, as the key derivation functions return no secret by value.
- Failed re-instantiate: the handle becomes uninstantiated, the stronger of the two readings of SP 800-90A §9.1.
- Environment row label: it names the row and says that the assurance is for the tested machine only. The module does not check the processor's identity at run time, because a machine that did not match would have no certified source to use.

**What is out of scope**

- The typed handle functions, `oxi_hmac_drbg_sha256_new` and `oxi_hmac_drbg_sha256_free` among them: they get no Rust wrapper. All 45 are deprecated and go at ABI 5, and `Drbg` reaches the same nine DRBGs.
- The testing interfaces `instantiate`, `instantiate_df`, `instantiate_no_df`, `reseed`, `reseed_df`, `reseed_no_df`, `generate_pr`, `generate_df_pr` and `generate_no_df_pr`: they serve the CAVP tests, take known entropy and are in no shipped build.
- `write_out`, the copy that every C function uses: the state can change between the last check and the end of the copy. Closing that window means serializing output against state changes across the whole library, so it belongs to the module's own specification.
- The entropy source crate `oxicrypt-entropy`: it is a family of its own, with its own specification.

## Open risks

| # | Risk | Probe that settles it |
|---|---|---|
| R1 | Reseeding every 16 KiB makes `Busy` common when many threads draw at once on the jitter path | 16 threads each drawing 16 MiB on the tested machine, counting `Busy` results and the throughput, and timing one cold reseed, run before the build |
| R2 | x86_64 Linux machines in ordinary use fail the timer check, and the module refuses to run on them | the timer check on the CI runners and on a virtual machine without an invariant counter, run before the build |

## Out of scope

- The entropy source itself: `oxicrypt-entropy` has its own specification work. That includes the continuous test for short periodic timer patterns that IG D.K Resolution 14 calls for, which must land before the ESV submission.
- The ESV certificate. A submission waits for it.
- Claiming SP 800-90C conformance, which needs an RBG certificate.
- A CTR_DRBG counter shorter than the block (issue #151). SP 800-90A permits the full-block counter the module uses.
- ACVP registration of the DRBGs under the revision `SP800-90Ar1` (issue #149).
