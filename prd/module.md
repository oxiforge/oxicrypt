# The module is initialized once, with an algorithm profile and an acceleration setting, in one validated configuration, and compares secret values in constant time

Status: approved, with its acceptance criteria in `ISA.md`, by the merge of the pull request that adds this file.

## Terms

- **Implementation.** One body of code that computes an operation of an algorithm: the portable one, written in plain Rust, or an accelerated one, written with processor instructions that only some processors have.
- **Operation.** The unit that has implementations, with one shape of input and output: the SHA-256 compression, the AES block function. The family PRDs name theirs. The same computation on another shape, such as a permutation of eight states at once beside one of four, is another operation.
- **Dispatch site.** A place where an operation with more than one implementation chooses which to run. An operation has one for each function it offers: a block cipher has one for encryption and one for decryption.
- **Probe.** The function that reports whether the processor, and where it matters the operating system, can run one accelerated implementation.
- **Tested.** The state of an implementation whose own self-test has passed in this process. Only a tested accelerated implementation serves a dispatch site.
- **Acceleration setting.** The module-wide choice, made at initialization, of whether dispatch sites may run accelerated implementations: off or on.
- **Algorithm profile.** The module-wide choice, made at initialization, of which approved algorithms the module offers.
- **Initializer.** A function that starts the module: it runs the power-up self-tests and, when they pass, stores the profile and the setting.
- **Validated configuration.** The build of the library that is submitted for validation, as `docs/validation/validated-configuration.toml` defines it.
- **Accelerated crate.** A crate that holds accelerated implementations and no portable one, such as `oxicrypt-sha-accel`. The validated-configuration definition lists them.
- **Constant-time comparison.** A comparison of two byte strings whose running time depends on their length and not on their contents, so that the time it takes does not tell an observer where the strings first differ.
- **Final state check.** A read of the module state after a function's last computation and before it releases output or a verdict, by `oxicrypt_module::require_operational_for_output`.

## Review scope

- `crates/oxicrypt-module/src/lib.rs`: `initialize_with*`, `active_profile`, `ct_eq`, `secret_eq`
- `crates/oxicrypt-ffi/src/lib.rs`: `oxi_init*`, `oxi_active_*`, `oxi_secret_eq`
- `crates/oxicrypt-ffi/include/oxicrypt.h`: `oxi_init*`, `oxi_active_*`, `oxi_secret_eq`
- `oxicrypt/src/module.rs`: `init*`, `secret_eq`
- `crates/oxicrypt-zeroize/src/lib.rs`: `zeroize_m*`

This document covers the part of the module surface that chooses and reports how the module is configured: the initializers, the readers of the profile, and what this feature adds beside them. It also covers the module's one constant-time comparison, which every family crate calls and which a caller reaches as a function of its own. From `oxicrypt-zeroize` it covers only the zeroizing functions for vector types that this feature adds. The rest of `oxicrypt-module` (the state machine, the service gate, the profile tables) is not reviewed here and has no document yet. The code of the accelerated crates and of the dispatch sites is reviewed in the family documents: `prd/hash-and-hmac.md` for SHA-256 and Keccak, `prd/aes.md` for AES and GHASH.

## Standards

| Design call | Document and clause | Verbatim quote | What it decides |
|---|---|---|---|
| Both executions tested | `NIST.FIPS-140-3-IG` 2.3.C Resolution | "Algorithm certificates: the accelerated algorithms shall be tested in both software/firmware only execution and PAA execution." | Every algorithm is run through the ACVP harness with the acceleration setting off and with it on. |
| One binary for both executions | `NIST.FIPS-140-3-IG` 2.3.C Testing requirements 2c | "There shall be no differences in module binaries executed on any of the OEs that are considered … whether testing with or without the PAA/PAI" | The accelerated implementations are compiled into every build and chosen at initialization. No cargo feature adds or removes one, so the binary tested without acceleration is the binary tested with it. |
| Software module with and without acceleration | `NIST.FIPS-140-3-IG` 2.3.C Resolution | "If the software or firmware component of the module can support a cryptographic algorithm natively (within the software/firmware) or by utilizing an available PAA or PAI, the module shall be defined as either a Software module embodiment or a Firmware module embodiment" | The module stays a software module: every operation has a portable implementation, and the setting only permits an accelerated one. |
| Which accelerators may be claimed | `NIST.FIPS-140-3-IG` 2.3.C Resolution | "To claim PAA/PAI in a submission, it shall be a “known” one from this IG." | The Security Policy claims only accelerators the list names, on processors the list names. An implementation whose instructions the list does not name is stated as a second implementation of its algorithm and not claimed as an accelerator until the list names it (Open risk R2). The family documents name the accelerators their implementations use and quote nothing of the list. |
| The known list: AES instructions | `NIST.FIPS-140-3-IG` 2.3.C Known PAAs | "PAA = AES-NI … Accelerator sub-functions for AES implementations" | AES-NI is claimable on the Intel and AMD processor families and micro-architectures the two entries name. |
| The known list: SHA instructions, Intel | `NIST.FIPS-140-3-IG` 2.3.C Known PAAs | "Atom, Celeron, Xeon, and Pentium with Goldmont, Goldmont Plus, Sunny Cove, or Golden Cove micro-architectures: PAA = Intel SHA Extensions" | The SHA extensions are claimable on these Intel families and micro-architectures only. A tested processor outside them is not a claim. |
| The known list: SHA instructions, AMD | `NIST.FIPS-140-3-IG` 2.3.C Known PAAs | "Ryzen series and EPYC series with Zen micro-architectures: PAA = SHA Extensions" | The SHA extensions are claimable on these AMD series. The list has no entry for AVX2 or for carry-less multiplication. |
| A self-test per implementation | `NIST.FIPS-140-3-IG` 10.3.A GeneralNote1 | "If the module contains different implementations (e.g., separate libraries, or two instances on the same or different hardware) of a single algorithm in an approved mode, each implementation of this algorithm shall be self-tested separately." | Each implementation behind a dispatch site has one power-up self-test that calls it directly, whatever the acceleration setting. |
| Self-tests before first use | `ISO.IEC.19790-2012` §7.10.3.2 | "The conditional test shall [10.27] be performed prior to the first operational use of the cryptographic algorithm." | An accelerated implementation serves a dispatch site only after its own self-test has passed in this process, whatever list the module was initialized with, and the setting is stored only after every self-test of the list has passed. |
| The accelerator in the Security Policy | `NIST.FIPS-140-3-IG` 2.3.C Additional Comment 8 | "PAA/PAI shall be illustrated in the module/TOEPP Security Policy diagram and clearly stated as a component in the related text description." | The Security Policy section lists the statement. |
| A documented defence against a timing attack is a claim | `NIST.FIPS-140-3-IG` 12.A Resolution | "If a cryptographic module has been purposely designed, built and publicly documented to mitigate one or more specific attacks, this section is applicable" | A comparison documented as constant-time is such a design. The Security Policy's section on the mitigation of other attacks names it, and the laboratory verifies the mechanism. |
| Which section a timing defence falls under | `NIST.FIPS-140-3-IG` 12.A Additional Comments | "Until requirements of SP 800-140F are defined, non-invasive mechanisms fall under ISO/IEC 19790:2012 Section 7.12 Mitigation of other attacks." | The claim is made under section 7.12 and under no non-invasive security section. |
| What the documents must say of it | `ISO.IEC.19790-2012` §7.12 | "then the module’s supporting documents shall [12.02] enumerate the attack(s) the module is designed to mitigate." | The attack named is the recovery of a secret value from the time a comparison takes. The Security Policy states the mechanism, how it is tested and its limit. |
| No verdict in the error state | `ISO.IEC.19790-2012` §7.10.1 | "The cryptographic module shall not [10.09] perform any cryptographic operations or output control and data via the control and data output interface while in an error state." | `secret_eq` checks the module state before it compares and again before it returns either answer. |

## User outcomes

**A caller who wants the processor's instructions used** initializes with the acceleration setting on: `Acceleration::On` in Rust, `oxi_init_accel(profile, 1)` in C. From then on every operation that has an accelerated implementation runs it wherever the processor supports one and its self-test has passed, with the same results. **A caller who changes nothing** gets the portable implementations, as before, unless another component of the same process initialized the module first with the setting on. Either caller can read the setting and the profile back and can list which implementations were self-tested and which are in use.

**An operator** sees one self-test per implementation of every operation that has more than one, at power-up, on every processor that can run it and whatever the setting, and reads in the Security Policy the setting, the accelerators claimed and the implementations per algorithm.

**A testing laboratory** finds one written definition of the validated configuration in the repository, a test that holds the build to it, and an ACVP harness that runs every vector set under either setting as one harness binary.

**A developer who adds an accelerated implementation** of an existing operation follows the list of "Adding an implementation" and changes nothing else.

**A caller who holds two secret values**, such as a session cookie and the stored one, compares them with `secret_eq` in Rust or `oxi_secret_eq` in C and learns only whether they are equal. The time the call takes depends on their length alone. **A developer of a family crate** compares secret-dependent bytes with `ct_eq` and writes no comparison of their own.

## Interfaces

### The setting

```rust
// oxicrypt-module
#[repr(u8)]
pub enum Acceleration { Off = 0, On = 1 }
pub fn initialize_with(integrity: &[KatEntry], tests: &[KatEntry], profile: AlgorithmProfile, acceleration: Acceleration) -> Result<(), Error>;
pub fn acceleration() -> Acceleration;
```

```c
int oxi_init_accel(int profile, int acceleration);
int oxi_active_acceleration(void);
```

- **Values.** `Off`: every dispatch site runs the portable implementation. `On`: every dispatch site runs an accelerated implementation wherever one is tested, which requires that the processor supports it, and the portable one elsewhere. There is no value per algorithm, per implementation or per architecture, and no environment variable is read.
- **Storage.** The setting is one `AtomicU8` in `oxicrypt-module`, beside the algorithm profile and governed as the profile is: the thread that wins initialization writes it once, with `Release`, in the step that stores the profile, after every self-test has passed; it is set back to `Off` if the final transition fails; `acceleration()` reads it with `Acquire`; a byte other than 1 reads as `Off`; no function changes it afterwards. Until it is stored it reads `Off`, so during the power-up self-tests every dispatch site runs the portable implementation.
- **`initialize_with`** is `initialize_with_profile` with the setting added, and returns what that function returns: `Error::IntegrityNotAttested` for an empty integrity list; `Error::SelfTestFailed` naming the first entry that fails, or the thread-id check on a platform that gives the caller no thread id; `Error::NotOperational` when a self-test calls it on the thread that is running the tests, and when the final transition finds the module already in its error state; `Error::AlreadyInitialized`; `Error::AlreadyFailed`. `initialize_with_tests` and `initialize_with_profile` keep their signatures and pass `Acceleration::Off`. The first initialization is authoritative: a later call with another setting returns `Error::AlreadyInitialized` and the first setting stays.
- **`oxi_init_accel`** checks, in order and before any initialization: `profile` is 0 to 3, else `InvalidInput = 5`; `acceleration` is 0 (off) or 1 (on), else `InvalidInput = 5`. It then behaves as `oxi_init` and returns the codes of `oxi_init`: `0` when the module is or becomes operational; `SelfTestFailed = 2` when a self-test of this call fails; `NotOperational = 1` when an earlier initialization failed. A later call that names another setting returns the first outcome, and the first setting stays. `oxi_init(profile)` is `oxi_init_accel(profile, 0)`, so a caller of `oxi_init` gets the portable implementations as before.
- **`oxi_active_acceleration`** is accepted in every state and returns 0 or 1: the stored setting, which is 0 before initialization and after a failed one. A caller that must know the setting in force calls it after initializing, as `oxi_active_profile` is used for the profile.
- **`acceleration()`** is accepted in every state.

### Which implementations were self-tested

```rust
// oxicrypt-module
pub struct Implementation {
    pub algorithm: &'static CStr,
    pub name: &'static CStr,
    pub accelerated: bool,
    pub tested: fn() -> bool,
    pub self_test: &'static str,
}
pub enum ImplementationStatus { NotTested = 0, Tested = 1, Selected = 2 }
pub fn implementation_status(list: &[Implementation], entry: &Implementation) -> Result<ImplementationStatus, Error>;
```

```c
size_t oxi_implementation_count(void);
int oxi_implementation_info(size_t index, const char **algorithm, const char **name, int *status);
```

- **The list.** Each algorithm crate that has a dispatch site exports `pub const IMPLEMENTATIONS: &[Implementation]` beside its `KATS`. `algorithm` names the operation and `name` the implementation; both are NUL-terminated constants of the algorithm crate, so the C interface hands them out as they are and a new entry adds no string to `oxicrypt-ffi`. The name of an accelerated implementation is unique in the module; a portable one is named `portable`. `tested` reports whether the implementation's own self-test has passed in this process, and `self_test` is the name of the `KATS` entry that runs it. Entries of one operation stand in dispatch order, the portable one last. `crates/oxicrypt-ffi/src/power_up.rs` lists the slices in one constant, as it lists the `KATS` slices.
- **Status.** It is computed from `tested` and the stored setting, the two things a dispatch site reads.
  - `NotTested`: the implementation's own self-test has not passed in this process, because the processor cannot run it or because the list the module was initialized with did not hold its entry. No dispatch site runs an accelerated implementation in this status. Through the C interface, whose list is complete, the status means that the processor cannot run it.
  - `Tested`: its self-test passed, and it is not the one its dispatch sites run under the stored setting.
  - `Selected`: its self-test passed, and it is the one its dispatch sites run when a caller reaches them: with the setting on, the first entry of its operation in list order whose `tested` is true; with the setting off, the portable entry. The status says nothing on whether a service of a given build reaches the site.
  - A portable implementation whose entry was not in the list still serves its dispatch sites, and reads `NotTested`.
- **`implementation_status`** returns `Error::NotOperational` unless the module is operational, because only then is the setting stored. `entry` is one element of `list`.
- **`oxi_implementation_count`** is accepted in every state and returns the number of entries in the module's list.
- **`oxi_implementation_info`** checks in order: `algorithm`, `name` or `status` NULL, `NullPointer = 10`; `index` not below the count, `InvalidInput = 5`; the module not operational, `NotOperational = 1`; then it writes the entry's two string pointers and the status as 0, 1 or 2, and returns `0`. On any other code nothing is written.

### The `oxicrypt` crate

- `pub enum Acceleration { Off, On }`.
- `Module::init_with(profile: Profile, acceleration: Acceleration) -> Result<Self, InitError>` and `Module::init_unpinned_with` with the same two parameters. `Module::init` and `Module::init_unpinned` keep their signatures and request `Off`.
- Each of the four initializers reads the active profile back and then the active setting. It returns `Error::ProfileMismatch` when the profile differs, whatever the setting, and otherwise `Error::AccelerationMismatch { active, requested }` when the library was already initialized with the other setting. `Module::init` and `Module::init_unpinned` request off, so a caller of either that finds the library initialized with the setting on receives `Error::AccelerationMismatch`.
- `Module::acceleration(self) -> Acceleration`, the counterpart of `oxi_active_acceleration`.
- `Module::profile(self) -> Profile`, the counterpart of `oxi_active_profile`, which has none today.
- `Module::implementations(self) -> Result<Vec<ImplementationInfo>, Error>`, the counterpart of the two list functions. `ImplementationInfo` has the public fields `algorithm: String`, `name: String` and `status: ImplementationStatus`, an enum of `NotTested`, `Tested` and `Selected`.

The `oxi` tool initializes with the setting off, as it does today.

### Comparing secret values

```rust
// oxicrypt-module
#[doc(hidden)] pub fn ct_eq(a: &[u8], b: &[u8]) -> bool;
#[must_use] pub fn secret_eq(a: &[u8], b: &[u8]) -> Result<bool, Error>;
```

```c
int oxi_secret_eq(const uint8_t *a, const uint8_t *b, uintptr_t len);
```

- **What it is.** The module has one constant-time comparison of byte strings. It is not an approved security function: it has no `Service` value and no profile check, and every profile offers it. It lives in `oxicrypt-module` because its service form reads the module state and every crate that verifies a value depends on that crate.
- **`ct_eq`** is the comparison itself. Strings of different lengths are unequal, and the function returns `false` for them at once: a length is not secret. For equal lengths it folds the exclusive-or of every pair of bytes into one accumulator byte, with no exit before the last pair, passes the accumulator through `core::hint::black_box`, and derives the answer from it by arithmetic, with no branch on it. The accumulator is a one-byte array that is zeroized before the function returns. `oxicrypt-module` depends on `oxicrypt-zeroize` for that, takes the process id of the fork row below from `oxicrypt-platform` where there is an operating system, and keeps `#![forbid(unsafe_code)]`. `ct_eq` reads no module state. It is the function a family crate calls inside a service that makes its own state checks, and it is outside the service interface, as the Security Policy says.
- **`secret_eq`** is the service form. In order: `require_operational`, else `Error::NotOperational`; `ct_eq`; the final state check, on whose refusal it returns `Error::NotOperational` in place of either answer; then `Ok(true)` for equal strings and `Ok(false)` for unequal ones.
- **`oxi_secret_eq`** compares two strings of one length. It checks in order: `a` or `b` NULL, `NullPointer = 10`, whatever `len`; `len` above `isize::MAX`, or a range that passes the end of the address space, `InvalidInput = 5`; then it calls `secret_eq` and returns `NotOperational = 1` for its refusal, `0` when the strings are equal and `TagMismatch = 22` when they differ. A `len` of 0 compares two empty strings, which are equal. The function writes nothing, so the two ranges may overlap or be the same range. A caller that treats every code but `0` as a rejection is correct under every outcome.
- **The `oxicrypt` crate.** `Module::secret_eq(self, a: &[u8], b: &[u8]) -> Result<bool, Error>`. For slices of different lengths it asks the library for the module state, so that a module that is not operational is reported first, and then returns `Ok(false)`. Otherwise it calls `oxi_secret_eq` and returns `Ok(true)` for `0`, `Ok(false)` for `22` and the `Error` variant of any other code.
- **One comparison in the module.** A crate inside the boundary compares secret-dependent bytes with `ct_eq` and holds no byte comparison of its own. Each family document names the functions of its crates that call it. The `tools/doc-guard` test `byte_comparisons_are_listed` reads the crates of the validated-configuration definition and finds, outside test code, every function whose name contains `ct_eq`, `eq8`, `bytes_eq`, `bytes_equal` or `difference`, every fold of exclusive-ors of bytes into an accumulator, and every comparison of two byte slices or byte arrays by `==`, `!=`, `eq`, `ne` or an iterator comparison. It fails on a site that is neither `oxicrypt_module::ct_eq` nor on the test's list. The list holds four kinds of entry, each with its reason: a check that its family document has reviewed and keeps, because it tests several conditions in one pass and is not an equality of two strings; a comparison of a number type (a field element, a scalar or a big integer, limb by limb), which is not a byte comparison; a comparison of values that are public, such as a length-prefixed identifier or a public key; and a comparison of secret-dependent bytes that a family review has not reached, with the family document that removes it. An entry whose site is gone fails the test, so the list shrinks with each review. A scan cannot tell a secret from a public value, so the review of each family document reads its entries of the second kind and confirms them.
- **Test-only entry points.** `oxicrypt-module` has the default-off feature `fault-injection`, which holds one checkpoint between the comparison and the final state check of `secret_eq` and a count of the zeroize calls of `ct_eq`. `oxicrypt-ffi` forwards its feature of that name to it. The validated build fails `validated_build_matches_its_definition` when the feature is on.
- **Evidence of the timing claim.** `tools/ct-validation` has the target `secret_eq`, which times `secret_eq` on 64-byte strings in three pairs of classes: equal against differing in the first byte, equal against differing in the last byte, and equal against random; and the control `secret_eq_leaky`, compiled under its `fixture` feature, which exits at the first difference and must be reported as a leak. The requirement is that the time depends on the length alone. The measurement is evidence for it and no proof: a clean verdict says that no difference was detected for the classes, the processor and the compiler of the run, and the Security Policy states that limit. The second piece of evidence is the compiled code: the disassembly of `ct_eq` in the release build of each release target holds one loop over the bytes with no conditional branch that depends on a byte or on the accumulator, and the record of each release holds that reading. `scripts/check-ct-eq-codegen.sh` makes the same check in CI on the release build of every release target, runner or none: it disassembles `ct_eq` and fails on a conditional branch other than three: the loop's own and, before the loop, the test of the two lengths against each other and the test of one length against zero.

### Dispatch, probes and self-tests: the rules every family follows

- **The shape of an accelerated implementation.** An accelerated crate has one public module per implementation, named for the implementation and never for its operation, so that a second implementation of an operation is a second module and renames nothing. The module holds:
  - `available() -> bool`, the probe;
  - `tested() -> bool`, which the implementation's list entry points to;
  - the serving functions, one for each function of the operation, each returning `bool`: `true` after the work is done, `false` with its arguments untouched;
  - the hidden `self_test(check) -> Option<bool>`, which returns `None` without calling `check` when the probe is false, and otherwise hands `check` the implementation's functions, returns `Some` of its result and records the implementation as tested when that result is `true`.
- **The state of an accelerated implementation** is one `AtomicU8` in its module with four values: not probed, unavailable, available and tested. The probe moves it out of the first; only `self_test` moves it to the last; nothing moves it back. `available` is true in the last two, `tested` in the last. A serving function does the work only in the state tested and returns `false` in the other three. A probe writes the byte only by a compare-and-exchange whose expected value is not probed, so a probe that loses the exchange, to another probe or to `self_test`, writes nothing and reads the byte again: no probe can write available over tested, and two threads that probe at the same time compute the same answer. `self_test` moves the byte from available to tested by a compare-and-exchange as well. The test is `a_probe_never_overwrites_the_tested_state`.
- **How a dispatch site decides.** It reads `oxicrypt_module::acceleration()`. On `Off` it runs the portable implementation. On `On` it calls the serving functions of its operation's accelerated implementations in the order of the list; the first that returns `true` has done the work, and when none does the site runs the portable implementation. The serving functions do not read the setting. A caller who initializes with a list that lacks an implementation's entry therefore gets the portable implementation at its sites, under either setting.
- **Cost.** One atomic load of the setting for each call of a dispatch site; with the setting on, one relaxed load of the state byte of each accelerated implementation the site tries, which is one where the first serves. The figures are benchmark records and not claims of this document: the record of "Zeroization inside the hash code" in `prd/hash-and-hmac.md` and the throughput cases of "Accelerated implementations" in `prd/aes.md` each hold their dispatch sites with the setting off and with it on, before and after the change.
- **Mid-message change.** The setting is stored once, at the end of initialization. An object that a worker thread began to feed during the self-tests may run the portable implementation first and an accelerated one afterwards. Both compute the same function, and an object's state has the same layout under both.
- **Probes.** A probe's decision is a private pure function of the processor's feature words and, where it reads one, the operating system's enabled-state word; the probe reads the words and calls it. A probe whose instructions use a register state that the operating system must enable checks that the operating system has enabled it. On an architecture for which an implementation has no code, its probe is the constant `false`. During power-up a probe is first called by its `self_test`, so no service call is the first to probe.
- **A self-test per implementation.** Each implementation behind a dispatch site has one entry in its crate's `KATS` that runs that implementation whatever the setting. The entry of an accelerated implementation calls `self_test` with the comparison as `check`; the entry of a portable implementation calls the portable functions and, when the comparison passes, sets a flag of its crate that its `tested` reads. The family documents state what each entry computes.
- **An implementation the processor may lack.** When `self_test` returns `None` the entry returns success without computing: the implementation stays untested, no dispatch site runs it, and its status is `NotTested`. When it returns `Some(false)` the entry fails. The functions handed to `check` do the work whatever the state, since the state tested does not exist before they have run.
- **Failure.** A mismatch is a self-test failure like any other: initialization returns `Error::SelfTestFailed` with the entry's name and the module enters its error state. The module does not fall back to the portable implementation.
- **Order.** One rule: an implementation's entry runs before the module can select the implementation. Every entry of the list runs before the setting is stored, and a serving function declines until its own entry has passed, so the rule holds wherever the entry stands. The entries stand after their crate's algorithm self-tests, in the order of `IMPLEMENTATIONS`, and each entry's name ends with the implementation's name in parentheses.
- **Registration.** The entries are ordinary elements of a crate's `KATS`, on every target and in every build, so the whole power-up list stays visible in source.
- **The module state in an entry.** Every entry calls `require_self_test_started` before anything else. When the call refuses, the entry returns `SelfTestFailure`, runs no implementation and does not mark its own tested, whatever its probe says.
- **Shape of an entry.** These entries take no token, build no service object and write no output: each computes on public vectors in locals and compares.
- **Other self-tests** run through the dispatch sites. At power-up that is the portable implementation, because the setting is not yet stored.
- **Counts.** No statement and no test holds a total that an added implementation changes. A crate's total of self-tests reads as its number of algorithm self-tests plus one per listed implementation. Each crate that has a list has the unit test `kats_hold_one_entry_per_implementation`, which requires `KATS.len()` to equal the crate's constant count of algorithm self-tests plus `IMPLEMENTATIONS.len()`; it replaces an assertion or documentation example that compares `KATS.len()` with a literal.
- **Zeroization.** One rule for every accelerated crate. A function that runs processor instructions on secret-dependent values keeps its working values (message words, round keys, hash subkeys, interleaved states, per-round scratch) in one aggregate that it zeroizes before it returns, on every path, and it has no early return after the aggregate is filled. A helper that works on those values takes the aggregate by reference. `oxicrypt-zeroize` gains `zeroize_m128(&mut [__m128i])` and `zeroize_m256(&mut [__m256i])`, compiled on x86-64, each a volatile write of zero over the slice as `zeroize_u64` is; the accelerated crates depend on `oxicrypt-zeroize` and add no `unsafe` block of their own for zeroizing. A value the compiler holds in a processor register is outside what Rust source can clear; that limit is stated once, in the Security Policy statement below, and is not relied on as a guarantee.
- **Tests.** Each is named here so that a criterion can cite it.
  - `tools/doc-guard`, `every_implementation_has_its_self_test`: fails when an entry of an `IMPLEMENTATIONS` list names no entry of the same crate's `KATS`, when a dispatch site calls a serving function that no entry of its operation stands for, or when the lists differ from the validated-configuration definition.
  - `tools/doc-guard`, `accelerated_functions_are_called_only_at_dispatch`: reads the workspace and fails on a call, outside test code, of a serving function anywhere but a dispatch site of its operation, or of a `self_test` anywhere but the `KATS` entry its list entry names. Probes and `tested` may be called anywhere.
  - `tools/doc-guard`, `accelerated_code_keeps_working_values_in_a_zeroized_aggregate`: reads every accelerated crate the definition lists and fails on a function carrying a `target_feature` attribute, or a helper it calls, that has a named local or a parameter of vector or array type outside the zeroized aggregate.
  - `tools/doc-guard`, `every_accelerated_implementation_is_required_on_a_runner`: stated under CI.
  - Each crate with a list, `implementation_self_tests_fail_on_a_changed_vector`: for every entry of the list, one byte of its vector is changed and the entry must fail.
  - Each crate with a list, `kats_hold_one_entry_per_implementation`: stated under Counts.
  - Each accelerated crate, `probe_decisions_match_recorded_words`: the decision function of every probe is given recorded feature words for a processor that has the instructions, for one that lacks each required bit in turn and, where the probe checks it, for an operating system that has not enabled the register state, and must answer true only for the first. This is the test of a probe that would wrongly answer true, and it runs both branches on any runner.
  - Each accelerated crate, `probes_agree_with_the_standard_library`: on an architecture for which the standard library has run-time detection, every probe equals it.
  - Each accelerated crate, `serving_functions_decline_until_tested`: in a process where `self_test` has not run, every serving function returns `false` and leaves its arguments untouched.
  - Each accelerated crate, `a_probe_never_overwrites_the_tested_state`: for every implementation, the state byte is set to each of its four values in turn through an entry point compiled only under `cfg(test)`, the probe's store is run against it, and the byte must change only from not probed; with the byte at tested, `tested` is still true afterwards. On a processor that has the instructions the test also runs `self_test` and the probe from two threads many times and requires the state tested at the end of every round.
  - `oxicrypt-ffi`, `dispatch_follows_the_setting_and_the_tested_state`: one child process per case (setting off; setting on; setting on with a list that lacks the entries of the accelerated implementations). Each accelerated module counts the calls it served in a counter compiled only under `cfg(test)` or `fault-injection`, and the test requires the count to be positive only in the second case, for the implementations whose probe is true.
- **Test switch.** The environment variable `OXI_REQUIRE_ACCEL`, which only test code reads, holds a comma-separated list of names of accelerated implementations. A test of an accelerated implementation whose probe is false returns early when the name is not in the variable and fails when it is. A name that no list entry carries fails the first test that reads the variable.

### Build

- No cargo feature adds or removes an implementation. An algorithm crate depends on the accelerated crates of its operations unconditionally, and the feature that made the dependency optional is removed; each family document names the one it removes. The test modules that such a feature gated compile in every test build.
- Each accelerated crate declares the feature `fault-injection`, default off, which compiles the served-call counter of its modules and nothing else.
- **CI.** The rows of the `features` job that pass a removed feature lose those flags; a row that then repeats another job is deleted. The requirement is per implementation: every accelerated implementation in an `IMPLEMENTATIONS` list is run, with its name in `OXI_REQUIRE_ACCEL`, by at least one job on a runner whose processor has it. Such a job runs the tests of the implementation's accelerated crate and of its dispatch sites, and the power-up and algorithm tests with the setting on. The `tools/doc-guard` test `every_accelerated_implementation_is_required_on_a_runner` reads the workflow and the lists and fails when a listed accelerated implementation is named by no job, or a job names one that no list holds. A job may require several implementations, and an implementation for another architecture is required by a job on a runner of that architecture. Where the repository's workflows have no runner with an implementation's instructions, the build adds one and names it; none is missing for the implementations listed, as Platform behaviour relied on records.
- These are brought into agreement with this document: `README.md` (the features table and the "Performance build" command), `docs/power-up-performance.md`, `docs/api.md`, the text of `AGENTS.md` that describes the accelerated crates, and in `ISA.md` the principle and decision lines on processor acceleration and the criteria this design supersedes. Each then says that the accelerated code is compiled in, selected by the acceleration setting, self-tested at power-up and part of the validated configuration. The header, `abi/v4.txt`, the symbol inventory of the `oxicrypt` crate and the LAMA manifest gain the four C functions and the Rust items above.

### The validated configuration

The definition is `docs/validation/validated-configuration.toml`, a new file. `docs/validation/` already holds the public record of algorithm testing, the Security Policy is held outside the repository, and a data file lets the test and a reader use the same text. `AGENTS.md` lists it among the canonical homes. It states:

- the release targets, and for each the package and profile the library is built from (`oxicrypt-ffi`, release) and the build command of `.github/workflows/release-artifacts.yml` that produces it;
- the crates inside the boundary, and which of them are accelerated crates;
- every cargo feature that a crate inside the boundary or `oxicrypt-ffi` declares, with on or off for each release target and the reason. When this change lands every feature is off on every target except `raw-counter` of `oxicrypt-entropy`, which is on for the targets on which `oxicrypt-drbg` turns it on. `fault-injection` and `testing-interfaces` are off wherever declared, as are `parallel` of the post-quantum crates and `accel-keccak` of `oxicrypt-ml-dsa`, which `prd/hash-and-hmac.md` explains;
- that the module is single-threaded: it creates no thread, and no thread-pool crate is in its dependency graph;
- the implementations per operation, one line each, equal to the `IMPLEMENTATIONS` lists;
- the implementations excluded, each with its reason. None is excluded when this change lands.

**An excluded implementation** is one whose code is in an accelerated crate and which the validated configuration must not run, for example while a request to add its instructions to the known list of IG 2.3.C is pending. The setting cannot turn one accelerated implementation on without the others, so the exclusion is made in the code and recorded in the definition: the implementation has no entry in `IMPLEMENTATIONS`, no entry in `KATS` and no call at a dispatch site, and its line in the definition moves to the excluded list. The binary is the same under both settings, as before. Ending the exclusion is the reverse edit.

Its one test is `validated_build_matches_its_definition`, in `tools/doc-guard`. For each release target it resolves the feature set of `oxicrypt-ffi` built alone for that target, over normal dependency edges only, so that the features other workspace members and development dependencies turn on do not enter. It fails when:

- a resolved feature differs from the definition's value for that target;
- a crate inside the boundary declares a feature the definition does not list;
- the crates in the resolved graph of the library, with the C interface crate and build tools set aside, differ from the list of module crates in the definition;
- a build command of the release workflow passes a feature flag, or differs from the definition's build command for its target;
- the targets the release workflow builds, or the targets on which CI checks the compiled `ct_eq`, differ from the definition's list of targets;
- a thread-pool crate is in the resolved graph, or a source file of a crate inside the boundary names the standard library's thread module outside test code and outside an item gated on a feature the definition lists as off;
- the definition's list of implementations differs from the `IMPLEMENTATIONS` lists;
- a module of an accelerated crate is neither behind a list entry nor on the excluded list, or is on both.

### Algorithm testing (IG 2.3.C)

The ACVP harness takes `--acceleration off` or `--acceleration on`, default off, and initializes through `initialize_with`. The harness is built with the testing interfaces of the algorithm crates and is not the validated library; the requirement met here is one harness binary under both settings, and the library itself has no build that differs by acceleration. On a processor on which, with the setting on, any accelerated implementation reads `Selected`, the whole registered set of vector sets is run under each setting; on any other, under off only. `docs/validation/acvp-demo-evidence.json` records, for each vector set, the setting and the implementations whose served-call counter moved while that set ran: the harness, built with `fault-injection` of the accelerated crates, reads each counter before and after the set. An implementation whose status is `Selected` but which served no call of a set is not named for that set, so `keccak-avx2` is not named for a vector set that never reaches the four-way permutation. A row graded up to 2026-12-21, before the setting existed, needs neither, and an LMS row of that time needs no handler of today's harness; such a row counts as no run under either setting and is not relabelled. `docs/validation/ACVP-EVIDENCE.md` is generated from the record.

### Adding an implementation

A later accelerated implementation of an operation that exists, on any architecture, adds exactly these:

- its module, in an accelerated crate, with its review in its family's document: the probe and its decision function, `tested`, the serving functions and `self_test`;
- one call at each dispatch site of its operation;
- one entry in its crate's `IMPLEMENTATIONS` and one entry in `KATS` that runs it;
- one row in each of the two tables in the tests of its crate's `implementations` module;
- one row in `SERVED` of the ACVP harness and one in `MODULES` of the C interface's dispatch test;
- where the `miri` job of CI runs its crate on its architecture, the name of its known-answer test on that crate's line of the table in the part `base` of `scripts/run-miri.sh` and its target feature in that part's build flags, and a line there for its crate if the crate is new;
- one line in the validated-configuration definition, and its crate there if the crate is new;
- its name in `OXI_REQUIRE_ACCEL` of a CI job on a runner whose processor has it;
- where its working values have a vector type for which `oxicrypt-zeroize` has no function, that function;
- where its architecture gives a process no instruction that reports processor features, the operating-system facility its probe reads, which that review designs;
- a run of the ACVP sets with the setting on, on a processor that has it.

Nothing else changes: the setting keeps its two values, no function, export, type, status or result code is added or renamed, and, apart from the tables listed above, the tests named in this document read the lists and the definition, not a fixed set of names or a fixed count. An ARMv8 SHA-256 compression, for example, is a second accelerated entry of the SHA-256 compression: on an x86-64 processor its probe is the constant `false` and its status is `NotTested`, and on an ARMv8 processor the same holds for the entry that uses the x86-64 SHA extensions. A dispatch site may hold several accelerated implementations that one processor supports; the order of the list decides, and each is still self-tested.

This promise is limited to implementations that keep an existing operation's shape of input and output. An implementation that changes the shape, such as a permutation of eight states at once, is a new operation: it brings its own portable implementation, its own list entries, self-test entries and vectors, its own dispatch sites and its own callers, and the review that adds it designs them.

## States and transitions

| State | Event | Result |
|---|---|---|
| Power-off | `initialize_with`, `oxi_init_accel`, `Module::init_with`, or an existing initializer, which passes off | The self-tests run, every dispatch site on its portable implementation and every implementation the processor supports through its own entry, which marks it tested. On success the profile and the setting are stored and the module is operational. On a failure the setting stays off and the module is in its error state. |
| Power-off | `initialize_with` with an empty integrity list | `Error::IntegrityNotAttested`; the module is in its integrity-unverified state. Nothing is stored. |
| Power-off | `oxi_init_accel` with a profile outside 0 to 3 or a setting outside 0 and 1 | `InvalidInput = 5`. Nothing is initialized. |
| Self-test, on another thread | Any initializer | Waits for the first initialization, then returns its outcome. Nothing is stored. |
| Self-test, in a child process forked while the tests ran | Any initializer | Rust `Error::AlreadyFailed`; C `NotOperational = 1`, at once: the thread that ran the tests is not in the child, so the call does not wait for it. The module in the child is in its error state, its profile and acceleration setting return to their defaults, unrestricted and off, and the parent is not affected. The child is recognised by its process id: one that has the id of the process that began the self-tests, as in another process-id namespace, is not recognised, and its call may not return. |
| Operational, in a child process forked after initialization | Any call | As in the parent. The child inherits the state, the profile, the setting and which implementations are tested, and runs no self-test. |
| Self-test, on the thread that runs the tests | Any initializer, called by a self-test | `Error::NotOperational` naming the self-test state, at once. Nothing is stored. |
| Self-test | The entry of an implementation | A portable one computes and compares. An accelerated one whose probe is true does the same and becomes tested; one whose probe is false returns success and stays untested. |
| Operational | Any initializer, with the same setting or another | Rust `Error::AlreadyInitialized`; C `0`. The stored profile and setting do not change. |
| Error or integrity unverified | Any initializer | Rust `Error::AlreadyFailed`; C `NotOperational = 1`. |
| Any | `acceleration`, `active_profile`, `oxi_active_acceleration`, `oxi_active_profile`, `oxi_implementation_count` | The stored value, off and unrestricted until one is stored; the count. |
| Any but operational | `implementation_status`, `oxi_implementation_info` | `Error::NotOperational`, `NotOperational = 1`. Nothing written. |
| Operational | `implementation_status`, `oxi_implementation_info` | The status of the entry. |
| Operational, setting off | A call that reaches a dispatch site | The portable implementation. |
| Operational, setting on | A call that reaches a dispatch site | The first accelerated implementation in list order that is tested; the portable one when none is. |
| Any but operational | `secret_eq`, `oxi_secret_eq`, `Module::secret_eq` | `Error::NotOperational`, `NotOperational = 1`. Nothing is compared. |
| Operational | `secret_eq`, `oxi_secret_eq`, `Module::secret_eq` | The answer: `Ok(true)` or `Ok(false)`; `0` or `TagMismatch = 22`. |
| The module fails while a comparison runs | The final state check of `secret_eq` | `Error::NotOperational`, `NotOperational = 1`, in place of either answer. |
| Any | `ct_eq` | The answer. It reads no module state; the service that calls it makes the checks. |

## Failure paths

| Failure | Caller's data | Result |
|---|---|---|
| `oxi_init_accel`: profile code out of range; setting code out of range | Nothing initialized | `InvalidInput = 5`, the profile checked first |
| Mismatch in the self-test of an implementation | No service output; no fallback to the portable implementation | `Error::SelfTestFailed` naming the entry, C `SelfTestFailed = 2`; the module enters its error state |
| The processor, or its operating system, does not support an accelerated implementation | The probe is false; the self-test entry returns success without computing; the dispatch site runs the next implementation | No error. Status `NotTested`, C status 0 |
| The list the module was initialized with lacks an implementation's entry | The implementation is not tested; if accelerated, its serving functions return `false` and the dispatch site runs the next implementation | No error. Status `NotTested` |
| An empty integrity list | Nothing stored | `Error::IntegrityNotAttested`; the module is in its integrity-unverified state |
| A later initialization names another setting or profile | The first setting and profile stay | Rust `Error::AlreadyInitialized`; C the first outcome; the `oxicrypt` crate `Error::ProfileMismatch` when the profile differs, otherwise `Error::AccelerationMismatch` |
| An initialization after a failed one | Nothing stored | Rust `Error::AlreadyFailed`; C `NotOperational = 1` |
| `oxi_implementation_info`: a NULL pointer; an index not below the count; a module not operational | Nothing written | `NullPointer = 10`; `InvalidInput = 5`; `NotOperational = 1`, checked in that order |
| `implementation_status` on a module not operational | Nothing returned | `Error::NotOperational` |
| The final transition to operational fails after the tests passed, because a conditional self-test entered the error state meanwhile | The profile is set back to unrestricted and the setting to off | `Error::NotOperational` naming the state found |
| `oxi_secret_eq`: a NULL pointer; a length above `isize::MAX` or a range past the end of the address space; a module not operational | Nothing is read | `NullPointer = 10`; `InvalidInput = 5`; `NotOperational = 1`, checked in that order |
| The two strings differ | Nothing is written by any form | `Ok(false)`; C `TagMismatch = 22` |
| `secret_eq` or `Module::secret_eq` given slices of different lengths | Nothing is read | `Ok(false)`, after the module state check |

## Numbers

| Number | Value | Derivation | Load it is sized for |
|---|---|---|---|
| Acceleration setting values | 2: off (0), on (1) | One switch for every implementation | `Acceleration`, `oxi_init_accel` |
| Implementation status values | 3: 0 not tested, 1 tested, 2 tested and selected | What a caller can need to know of one implementation | `ImplementationStatus`, `oxi_implementation_info` |
| States of an accelerated implementation | 4: not probed, unavailable, available, tested | The probe's three, and the one its self-test adds | One `AtomicU8` per implementation; one load per serving call |
| Storage of the setting | 1 byte | One `AtomicU8`, as the profile | One load per dispatch |
| C functions added | 4 | `oxi_init_accel`, `oxi_active_acceleration`, `oxi_implementation_count`, `oxi_implementation_info` | Header, `abi/v4.txt` |
| `OXI_ABI_VERSION` | 4, unchanged | The additions change no existing function | Existing callers |
| Implementations listed | The sum of the lengths of the `IMPLEMENTATIONS` lists | Derived: no document and no test holds the figure | `oxi_implementation_count` |
| Self-tests of a crate with a list | Its algorithm self-tests plus one per listed implementation | Derived, by the rule of Counts | `kats_hold_one_entry_per_implementation` |
| ACVP runs per vector set | 2 on a processor with a selected accelerated implementation, 1 elsewhere | IG 2.3.C: both executions | The registered set |
| Threads the module creates | 0 | The validated configuration is single-threaded | The definition and its test |
| Equality comparisons of secret-dependent bytes in the module | 1, `ct_eq` | One function to prove and to measure | Every family crate; `byte_comparisons_are_listed` |
| Longest strings `oxi_secret_eq` compares | `isize::MAX` bytes | The bound every C function of the library puts on a length | One call |
| Strings timed by the `secret_eq` target | 64 bytes | The longest MAC the module produces | `tools/ct-validation` |

## Platform behaviour relied on

| Behaviour | Confirmed by |
|---|---|
| A `Release` store followed by `Acquire` loads of an `AtomicU8` gives every later reader the stored value | The Rust standard library's atomics; the profile is stored the same way |
| The feature words a probe reads do not change while a process runs | The architecture manuals of each implementation's processor family. The probes cache one answer per process |
| Cargo can resolve the features of one package for one target over normal dependency edges only, apart from the rest of the workspace | `validated_build_matches_its_definition`, which resolves the features of `oxicrypt-ffi` built alone for each release target and finds the build equal to the definition (ISC-513). It fails when one feature's value differs from the definition's, and `testing-interfaces`, which a workspace member turns on, is not in the result |
| An accelerated implementation computes the same function as the portable one | The oracle tests of the family documents, and the implementation self-tests |
| The standard library's run-time detection makes the checks a probe must make, on the architectures where it exists | Its documentation; `probe_decisions_match_recorded_words` does not depend on it |
| Each listed accelerated implementation has a CI runner whose processor has it | The CI job `accelerated`, which prints the processor flags and names every listed implementation in `OXI_REQUIRE_ACCEL`. It passed with `sha-ni`, `keccak-avx2`, `aes-ni` and `pclmul` named, on a runner whose printed flags hold all four (ISC-512). A name in `OXI_REQUIRE_ACCEL` makes the job fail, not skip, where the processor lacks it |
| `black_box` keeps the compiler from turning the fold of `ct_eq` into a loop that exits at the first difference | `tools/ct-validation`, target `secret_eq`, on the machine that runs it, with its control `secret_eq_leaky`; not guaranteed by the compiler (Open risk R5) |

## Parity with the existing surface

The columns are the checks the new functions make. A cell describes the function before this change.

- **Codes:** an argument outside its values is refused with `InvalidInput` before anything is initialized.
- **First wins:** a later call stores nothing and returns the outcome of the first.
- **After tests:** what the call stores is stored only after every self-test has passed.
- **Setting:** the call takes or reports the acceleration setting, or passes off.
- **Documented:** the rustdoc, or the header contract, lists each code the function returns, in order.
- **Rust:** the `extern "C"` function has a counterpart in the `oxicrypt` crate.

| Function | Codes | First wins | After tests | Setting | Documented | Rust | Disposition |
|---|---|---|---|---|---|---|---|
| `initialize_with_tests`, `initialize_with_profile` | n/a | Y | Y | N | Y | n/a | in scope |
| `active_profile` | n/a | n/a | n/a | n/a | Y | n/a | consistent |
| `oxi_init` | Y | Y | Y | N | Y | Y | in scope |
| `oxi_active_profile` | n/a | n/a | n/a | n/a | Y | N | in scope |
| `Module::init`, `Module::init_unpinned` | n/a | Y | Y | N | Y | n/a | in scope |
| New: `initialize_with`, `acceleration`, `implementation_status` | n/a | Y | Y | Y | Y | n/a | consistent |
| New: `oxi_init_accel` | Y | Y | Y | Y | Y | Y | consistent |
| New: `oxi_active_acceleration`, `oxi_implementation_count`, `oxi_implementation_info` | Y | n/a | n/a | Y | Y | Y | consistent |
| New: `Module::init_with`, `Module::init_unpinned_with`, `Module::acceleration`, `Module::profile`, `Module::implementations` | n/a | Y | Y | Y | Y | n/a | consistent |
| New: `zeroize_m128`, `zeroize_m256` (`oxicrypt-zeroize`) | n/a | n/a | n/a | n/a | Y | n/a | consistent |
| New: `ct_eq`, `secret_eq` | n/a | n/a | n/a | n/a | Y | n/a | consistent |
| New: `oxi_secret_eq` | Y | n/a | n/a | n/a | Y | Y | consistent |
| New: `Module::secret_eq` | n/a | n/a | n/a | n/a | Y | n/a | consistent |

The three comparison functions store nothing and take no setting, so only the checks on codes, documentation and the Rust counterpart apply to them. Setting is N for the existing initializers because none passes a setting today; each passes off when the change lands. Rust is N for `oxi_active_profile` because `Module` has no reader of the active profile; `Module::profile` is added. The two zeroizing functions take a slice and return nothing, so only the documentation check applies to them.

## Memory safety and verification

| Check | Target | What it shows | Disposition |
|---|---|---|---|
| `SAFETY` comments | `oxi_implementation_info` in `crates/oxicrypt-ffi/src/lib.rs`, the one function of this document that takes pointers, and the helpers it calls to check and write its three out-pointers. The other three C functions take no pointer. Also `zeroize_m128` and `zeroize_m256`, and every accelerated crate the definition lists. | Every unsafe block states why its contract holds; `clippy::undocumented_unsafe_blocks` reports none in the function or in the two zeroizing functions. `scripts/check-unsafe-safety-comments.sh` takes its list of accelerated crates from the validated-configuration definition, so a new accelerated crate is watched without an edit to the script. | in scope |
| Kani | `acceleration_decodes_every_byte` (`oxicrypt-module`); `implementation_info_writes_only_on_success` (`oxicrypt-ffi`), both listed in `scripts/check-kani-proofs.sh` | The first: for every `u8`, the stored byte decodes to `On` for 1 and to `Off` for every other value. The second: for every index of the word size and every combination of NULL and non-NULL out-pointers, the function writes through no pointer unless it returns `0`, and returns `NullPointer` before `InvalidInput`. Kani cannot run the power-up, so the second proof replaces two things with stubs: the read of the module state, which returns any state, and the module's list, which is a fixed list of two entries whose `tested` returns any value. The proofs show nothing about timing and nothing about the probes or the processor instructions. | in scope |
| Fuzzing | `crates/oxicrypt-ffi/fuzz/fuzz_targets/module_settings.rs` (added by this feature), over `oxi_init`, `oxi_init_accel`, `oxi_active_profile`, `oxi_active_acceleration`, `oxi_implementation_count` and `oxi_implementation_info` | No crash and no out-of-bounds access under the sanitizer build; the code of each call is the first failing check of this document; a canary shows each out-pointer's target unwritten on every failure; after the first initialization no call changes the value either reader returns. | in scope |
| Miri | The unit tests of `oxicrypt-module` for the setting and for the status over a list built in the test, and the tests of `oxicrypt-ffi` for the checks the four C functions make before the module is operational (argument codes, a NULL pointer, an index out of range, the refusal in the power-off state), added to the selection of the CI job `miri` | No undefined behaviour on the paths the tests run. Three kinds of test are left out of the Miri selection by name and run in the ordinary test jobs: a test that starts a child process, which every test of a second initialization outcome needs, since a process initializes once; a test that needs an operational module, because the power-up calls the probes; and every test that calls a probe or an accelerated function, because Miri is not relied on to execute the instruction that reads the processor's feature words. `probe_decisions_match_recorded_words` reads no processor and is in the selection. | in scope |
| `SAFETY` comments, the comparison | `oxi_secret_eq` and the helpers it calls to check its two ranges | Every unsafe block states why its contract holds. `ct_eq` and `secret_eq` have no unsafe block: `oxicrypt-module` forbids unsafe code. | in scope |
| Kani, the comparison | `ct_eq_equals_slice_equality` (`oxicrypt-module`), listed in `scripts/check-kani-proofs.sh` | For every pair of byte strings of up to 8 bytes each, of equal or different lengths, `ct_eq(a, b)` equals `a == b`. The proof shows the answer is correct and nothing about timing. | in scope |
| Fuzzing, the comparison | `oxi_secret_eq`, added to `crates/oxicrypt-ffi/fuzz/fuzz_targets/module_settings.rs` | No crash and no access outside the two ranges; the code of each call is the first failing check of this document; `0` exactly when the two ranges hold equal bytes. | in scope |
| Miri, the comparison | The unit tests of `ct_eq` in `oxicrypt-module`, and the tests of `oxi_secret_eq` for the checks it makes before the module is operational, added to the selection of the CI job `miri` | No undefined behaviour on the paths the tests run. A test that needs an operational module runs in the ordinary test jobs, as above. | in scope |

## Comments

Every source file this change touches meets the **Comments** rules of `AGENTS.md` when the change lands, over the whole file and not only its changed lines. A comment that is none of the kinds those rules list is removed. A comment that claims a property is backed by a test that fails without it, says that the property is unproven, or is removed.

## Security Policy

The Security Policy is held outside this repository. Its edits for this document are one pull request there, merged together with the change it describes. `tools/doc-guard` gains an assertion for each statement below.

- **The acceleration setting.** Its two values, that it is chosen at initialization, defaults to off and is fixed for the life of the process, the functions that set it and read it back, and that no environment variable or later call changes it.
- **Processor accelerators (IG 2.3.C).** The accelerators claimed, each from the known list and each on a tested processor whose family and micro-architecture the list names, shown in the module diagram and named as components in its text (Additional Comment 8). An implementation whose instructions the list does not name is listed as an implementation and not claimed as an accelerator, or is excluded as the definition records (Open risk R2).
- **Implementations per algorithm.** One table: each operation, its implementations, and the processor condition under which each runs. Its rows are the entries of the `IMPLEMENTATIONS` lists.
- **Both executions tested (IG 2.3.C).** That every algorithm was tested with the setting off and with it on, that the module has no build that differs by acceleration, and the tested environments with and without acceleration.
- **Self-tests per implementation (IG 10.3.A).** The self-test list names one entry per implementation and states every total as the algorithm self-tests plus one per implementation. It says that an accelerated implementation runs only after its own self-test has passed in the process, that one the processor cannot run is not tested and never run, and names the functions that report which were tested.
- **The validated configuration.** The features of the build for each release target, that the module is single-threaded and creates no thread, and a pointer to the definition in this repository.
- **Register contents.** That an accelerated implementation zeroizes its working values in memory before it returns, and that values held in processor registers are not cleared, as a stated limit. This is the one statement of that limit; the family documents add none.
- **Mitigation of other attacks (IG 12.A, ISO/IEC 19790 §7.12).** The attack: recovery of a secret value from the time a comparison takes. The mechanism: one function, designed so that its running time depends on the length of the strings and not on their contents. It is offered to callers as `secret_eq` and `oxi_secret_eq`, and it makes the comparisons of secret-dependent bytes in HMAC, CMAC and AES, apart from the integrity check of AES key unwrap with padding, which has code of its own. RSA-OAEP decryption, EdDSA, ML-KEM, ML-DSA and SLH-DSA still compare with code of their own, and the policy claims nothing about it until each family's document moves it to this function. How it is tested: a timing measurement over three pairs of classes of input and a check of the compiled code, with a control that must be reported as a leak. Its limits: the measurement speaks for the processors and compiler it ran on; the lengths of the strings are not hidden; and a family whose review has not reached its comparison is named as not yet covered. Guidance to the operator: compare a received secret with `secret_eq`, never with a byte-by-byte comparison of the caller's own. `secret_eq` is in the services table as a service that is not a security function and has no approved-service indicator. `ct_eq` is named among the functions outside the service interface, with the reason: it is hidden from the documentation, takes no key and holds no state. The module's services make the state checks around it; a Rust caller that calls it directly uses no service of the module and gets no state check.

## This revision

Everything below is measured against release 0.28.0. `OXI_ABI_VERSION` stays 4. No C function is removed and no parameter, return type or output size changes.

**The comparison is an addition.** `ct_eq` and `secret_eq` in `oxicrypt-module`, `oxi_secret_eq` in the C library and `Module::secret_eq` in the `oxicrypt` crate are new, and one line is appended to `crates/oxicrypt-ffi/abi/v4.txt`. `oxicrypt-module` depends on `oxicrypt-zeroize`, and where there is an operating system on `oxicrypt-platform` for the process id. The documented meaning of `TagMismatch = 22` covers two strings that `oxi_secret_eq` finds unequal. Nothing breaks for a caller. The comparisons that the family crates hold of their own move to `ct_eq` family by family; `prd/aes.md` and `prd/hash-and-hmac.md` name the first.

**Not breaking:** `oxi_init`, `initialize_with_tests`, `initialize_with_profile`, `Module::init` and `Module::init_unpinned` keep their signatures and select the portable implementations, so a caller who changes nothing runs the code a default build runs today. The four C functions and the Rust items of Interfaces are additions.

**Breaking for builds that set an acceleration feature:**

- A build that names a cargo feature which a family document removes fails to resolve. The accelerated code is in every build, and a caller selects it with `Acceleration::On` at initialization, or `oxi_init_accel(profile, 1)`.
- A build that set such a feature ran the accelerated code without asking. After this change the same program runs the portable code until it initializes with the setting on.

**Breaking for direct users of an accelerated crate:** the crate-level functions are replaced by one module per implementation, and a serving function returns `false` until that module's `self_test` has passed in the process. The family documents name the functions.

**A caller who changes nothing can now receive `Error::AccelerationMismatch`:** `Module::init` and `Module::init_unpinned` request the setting off, and return that error when another component of the process initialized the library with the setting on. The remedy is for the two components to request the same setting.

**Additions:** `zeroize_m128` and `zeroize_m256` in `oxicrypt-zeroize`, and the `fault-injection` feature of each accelerated crate.

**Not breaking for Rust callers of the `oxicrypt` crate:** `Error` gains the variant `AccelerationMismatch`. The enum is `#[non_exhaustive]`, so every caller's `match` already has a wildcard arm.

## Rulings

- Accelerated implementations: compiled into the module. IG 2.3.C requires both executions tested with no difference in the module binary, and IG 10.3.A requires each implementation self-tested. Rejected: accelerated code behind cargo features that the validated build leaves off, because the binary tested without acceleration would then differ from any binary that has it, and the accelerated code would stay outside the validation.
- The control: one module-wide setting chosen at initialization, default off, with two values, stored and governed as the algorithm profile is. Existing callers get off. Rejected: an environment variable, which would be an input to the module outside its documented interfaces; a setting per algorithm or per implementation, which every later implementation would have to extend; a setting that can change after initialization, which the profile mechanism does not allow.
- Threads: the validated configuration is single-threaded and the module creates no thread. The `parallel` feature of the post-quantum crates is judged in their reviews.
- The validated-configuration definition: one file and one `tools/doc-guard` test, per release target, listing the crates inside the boundary.
- Later implementations are additive: "Adding an implementation" lists what one adds. No setting value, export, type or test of this document is named for an architecture or assumes one accelerated implementation per operation. The promise covers an implementation that keeps an existing operation's shape; a new batch width is a new operation.
- An accelerated implementation serves only after its own self-test passed in this process: the state is held in the implementation's own byte, and a list that lacks its entry leaves it unused. Rejected: trusting the caller's list, which the module cannot check. The guarantee holds against a wrong or shortened list; its limit for a caller of `self_test` is stated in the `self_test(check)` ruling below.
- Counts are derived: no document, Security Policy statement or test holds a total that an added implementation changes.
- Zeroization in accelerated code: one rule for every accelerated crate, with the vector-typed functions in `oxicrypt-zeroize`. Registers remain the stated limit.
- Tests and CI are keyed by the lists: the test switch names implementations, and each listed accelerated implementation is required on at least one runner.
- Review scope: narrowed to the initializers, the readers of the profile and the two new functions of `oxicrypt-zeroize`. The rest of `oxicrypt-module`, of `crates/oxicrypt-ffi/src/lib.rs` and of `oxicrypt-zeroize` is reviewed when its own feature or review arrives.
- Module per implementation (rule 2): an accelerated crate's interface is one module per implementation with `available`, `tested`, the serving functions and `self_test`, so that a second implementation of an operation renames nothing. Rejected: functions named for the operation, which fit one accelerated implementation per operation.
- `self_test(check)` (rule 2): the only way to mark an implementation tested is to run a comparison on its own functions. Rejected: a separate function that marks it, which a caller could reach without a test. The limit: `self_test` takes the caller's comparison and is public so that the algorithm crate can call it. A Rust integrator who calls it with a comparison that does not compare has circumvented the module deliberately; that is an integration fault that leaves the validated configuration, in the same class as initializing with a counterfeit integrity list, and the module cannot detect it and does not claim to. The C library does not export `self_test`, and `accelerated_functions_are_called_only_at_dispatch` covers the workspace only.
- Status 0 (rule 2): named `NotTested`, one value for an implementation the processor lacks and for one whose entry was not in the list, since in both no dispatch site runs it. Rejected: a fourth status value.
- Excluded implementations (rule 2): the definition can list an implementation as excluded, and the exclusion is an edit of the list, the `KATS` and the dispatch site, so that the claim of the other accelerators does not wait on one request for the known list. Rejected: a setting value per accelerator.
- The count of algorithm self-tests (rule 2): a named constant in each crate with a list, compared by `kats_hold_one_entry_per_implementation`.
- New initialization functions (rule 2): `initialize_with`, `oxi_init_accel` and `Module::init_with` take the setting as a parameter beside the profile, because the profile is chosen the same way; the existing functions keep their signatures. Rejected: a second parameter on `oxi_init`, which would change an exported signature.
- Mismatch on a later initialization (rule 2): the first setting stays and the C call returns the first outcome, as for the profile; the `oxicrypt` crate returns `Error::AccelerationMismatch`, as it returns `Error::ProfileMismatch`.
- Unknown stored value (rule 2): it reads as `Off`, the value that runs only the portable code.
- Implementation list and its functions (rule 2): `IMPLEMENTATIONS` beside `KATS`, `implementation_status`, `oxi_implementation_count` and `oxi_implementation_info`, with three status values. This is how the set of self-tested implementations is learned.
- A self-test per implementation that runs it directly (rule 2): also for the portable implementations, which the minimum of IG 10.3.A does not require while the other self-tests run them at power-up, so that every listed implementation has an entry of its own and a status read from its own test.
- An accelerated implementation the processor cannot run (rule 2): its entry returns success without computing and its status is `NotTested`. Rejected: an entry compiled only for some targets, which would hide part of the power-up list on the others.
- A failed accelerated self-test (rule 2): the module enters its error state. Rejected: continuing with the portable implementation, which would hide a fault from the operator.
- ACVP under both settings (rule 2): the whole registered set is run twice. Rejected: a list of the algorithms that reach a dispatch site, which could miss one.
- Home of the definition (rule 2): `docs/validation/`, as a data file. Rejected: `ISA.md`, which holds criteria and not build facts; the Security Policy, which is not in this repository.
- Test switch (rule 2): `OXI_REQUIRE_ACCEL`, read by test code only, lists the implementations whose tests must fail, not skip, on a processor that lacks them.
- `Module::profile` (rule 2): added, because every C function has a Rust counterpart and `oxi_active_profile` had none.
- Constant-time comparison: the module offers both forms, a general comparison here and HMAC verification inside the module (`prd/hash-and-hmac.md`). Rejected: HMAC verification alone, which leaves a caller's secret that is not an HMAC value with no function to compare it.
- Home of the comparison (rule 2): `oxicrypt-module`. Its service form reads the module state, which only that crate holds, and every crate that verifies a value already depends on it. Rejected: `oxicrypt-zeroize`, which cannot read the module state and which the stateful signature crates do not depend on; a new crate, which would add a crate inside the boundary for one function.
- Two functions (rule 2): `ct_eq` without a state check for use inside a service, and `secret_eq` with the state checks for a caller. Rejected: one function with the checks, which would make every family service check the state in the middle of its own computation and report a comparison's refusal as its own.
- No service identifier (rule 2): the comparison is not an approved security function and is offered under every profile. It still refuses when the module is not operational, because its answer is output.
- The C answer is the return code (rule 2): `0` for equal and `TagMismatch = 22` for unequal, as the verifying functions of the library return. Rejected: an answer written through a pointer, which a caller's error path can leave unread.
- Strings of different lengths (rule 2): unequal, answered at once. The lengths of the two strings are not hidden, and the rustdoc, the header and the Security Policy say so.
- The Rust answer (rule 2): `Result<bool, Error>` under `#[must_use]`. A caller of a general comparison asks in both senses, equal and different, so neither is an error; the C form makes unequal a code because a C caller tests one integer.
- The mechanism (rule 2): a fold of exclusive-ors with no early exit, the accumulator passed through `core::hint::black_box`, and an answer derived without a branch. Rejected: assembly for each target, which the crate's ban on unsafe code excludes; a third-party crate, which would enter the boundary for one function. The compiler gives no guarantee, so the claim rests on the measurement and the check of the compiled code.
- Sizes of the evidence (rule 2): the timing target uses 64-byte strings, the longest MAC the module produces, and the Kani proof covers strings of up to 8 bytes, enough to reach every path of a loop whose body does not depend on the index.
- The accumulator (rule 2): zeroized before return, since it holds bits of the difference between a secret and a guess.
- The other families' comparisons: out of scope here. Each is moved to `ct_eq` by the document of its own family, and `byte_comparisons_are_listed` names every one that remains with that document.

## Open risks

| # | Risk | Probe that settles it |
|---|---|---|
| R2 | The known list of IG 2.3.C is keyed by processor family and micro-architecture. It names AES-NI and the SHA extensions for the families quoted in Standards and has no entry for AVX2 or for carry-less multiplication. Two things are therefore open: whether each tested processor, and each CI runner used as evidence, is of a family and micro-architecture the list names for the accelerator claimed on it; and whether an implementation on unlisted instructions is an accelerator to claim, needs a request to add it to the list, or is a second implementation with nothing to claim. | Record the family and micro-architecture of every tested processor against the list, and ask the testing laboratory about the unlisted instructions. While a request for the list is pending or after one is refused, the implementation concerned is moved to the definition's excluded list, so the claim of the others does not wait. Under every answer the remaining implementations are compiled in, self-tested and tested under both settings; only the Security Policy statement on accelerators, the tested-environment table and the excluded list differ (laboratory question Q1). |
| R3 | The cost of the loads a dispatch site makes per call is unmeasured. | The benchmark records named under Cost, with the setting off and on. |
| R5 | A compiler may turn the fold of `ct_eq` into a loop that exits at the first difference, on some target or at some optimisation level. Source code cannot rule it out, and the two Android targets have no hosted runner that is a device and have not been measured. | Run the `secret_eq` target of `tools/ct-validation`, and its control, on the release build of each release target that has a runner, and record the verdicts. A target with no runner is named in the Security Policy as not measured. A leak verdict stops the claim for that target until the function is changed and measured again. |
| R6 | A laboratory may ask for more than a timing measurement before it accepts the claim under section 7.12, or may advise that a Level 1 module make no such claim. | The question put to the laboratory before submission, with the mechanism, the test and its limits. The laboratory determines the evidence and the documentation it requires. The mitigation is designed, built and documented, so IG 12.A applies to it whatever the answer, and no edit of the Security Policy removes that (laboratory question Q2). |
| R7 | A laboratory may hold that a function a Rust caller can call is a service even when it is hidden from the documentation, and so must refuse in the error state. Some of the hidden functions the Security Policy lists, `ct_eq` among them, read no module state or leave the check to their caller; the others check it themselves. | The question put to the laboratory before submission. If each such function has to refuse, it gains the state check or stops being callable from outside the module (laboratory question Q3). |

## Out of scope

- The code of the accelerated crates and of the dispatch sites: `prd/hash-and-hmac.md` and `prd/aes.md`.
- The rest of `oxicrypt-module`: the state machine, the service gate and the profile tables, per Rulings.
- The `parallel` feature of `oxicrypt-ml-dsa`, `oxicrypt-ml-kem` and `oxicrypt-slh-dsa`: judged in their reviews, per Rulings. It is off in the validated configuration.
- Accelerated implementations that do not exist yet: one that keeps an existing operation's shape arrives by the steps of "Adding an implementation"; one that does not is a new operation, designed in its own review.
- The rest of `oxicrypt-zeroize`: per Rulings.
- A setting per algorithm, an environment variable, and a change of the setting after initialization: per Rulings.
- The text of the Security Policy: this document lists its statements and quotes none.
- Moving the byte comparisons of the families whose documents this revision does not amend: per Rulings.
- Comparisons of number types (field elements, scalars, big integers): they are arithmetic of their own families and stay there.
- A comparison that hides the lengths of its inputs, and an ordering comparison (less than, greater than) in constant time.
