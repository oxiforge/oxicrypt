# The module encrypts, authenticates and wraps keys with AES

Status: approved, with its acceptance criteria in `ISA.md`, by the merge of the pull request that adds this file.

This is the specification of the AES family: the block cipher, the modes CBC, CTR, GCM, CCM, KW, KWP and XTS, the message authentication code CMAC, and the C and Rust interfaces to them. It was first approved as `prd/aes-gcm-iv-and-spec-update.md`. It is written against the module as `prd/drbg.md` specifies it.

## Terms

- **Mode.** A way of using the AES block cipher on data longer than one block, or to produce an authentication tag. Each is defined by one part of SP 800-38.
- **AEAD.** Authenticated encryption with associated data: GCM and CCM. Associated data (AAD) is authenticated and not encrypted.
- **Key schedule.** The round keys the cipher derives from a key. It is as sensitive as the key.
- **Forward and inverse cipher.** AES encryption and decryption of one block. SP 800-38F lets key wrapping be built on either.
- **KW and KWP.** AES key wrap, and key wrap with padding, SP 800-38F. A semiblock is 8 bytes. The key that wraps is the key-encryption key (KEK).
- **Invocation.** For GCM, one encryption under a key. For CCM, one call of the block cipher under a key.
- **Tag and MAC length.** The number of bytes of the authentication value that are sent and compared.
- **Key handle.** The C object that holds one key for one mode, for example `OxiAesGcmKey`.
- **Approved-service gate.** As `prd/drbg.md` defines it: the module is operational, and the active algorithm profile admits the service.
- **Final state check.** A read of the module state after a function's last computation and before it releases output or a verdict, by `oxicrypt_module::require_operational_for_output`. The two key setters that the self-tests use read it by `require_self_test_started` instead.
- **Error state.** The terminal module state after a self-test or entropy failure, in which every service refuses.
- **Testing interface.** A function compiled only under the default-off feature `testing-interfaces`.
- **ACVP.** The protocol by which NIST's server tests an algorithm implementation.

## Review scope

- `crates/oxicrypt-aes`
- `crates/oxicrypt-aes-accel`
- `crates/oxicrypt-cmac`
- `crates/oxicrypt-ffi/src/aes.rs`
- `crates/oxicrypt-ffi/include/oxicrypt.h`: `oxi_aes_*`
- `oxicrypt/src/ops.rs`: `aes_*`

`oxicrypt-aes-accel` holds the accelerated implementations of the AES block function and of the GHASH multiplication. It is compiled into every build of the module, and the acceleration setting of `prd/module.md` decides whether the dispatch sites of `oxicrypt-aes` run it. It is self-tested at power-up and is part of the validated configuration. This document covers its self-tests, its use of the setting, its module shape and its zeroization, because its code is the family's.

## Standards

| Design call | Document and clause | Verbatim quote | What it decides |
|---|---|---|---|
| The module draws the whole GCM IV | `NIST.FIPS-140-3-IG` C.H Scenario 2 | "The generation shall use an Approved DRBG that is internal to the module’s boundary" | `gcm_encrypt` takes a DRBG and no IV. No production function encrypts under an IV the caller chose. |
| Every IV is a fresh draw | `NIST.FIPS-140-3-IG` C.H Scenario 2 | "However, this would be submitted under Scenario 4 given addition constraints" | That sentence covers IVs made by incrementing the last one. The module never does that, and the Security Policy says so. |
| Encryptions per GCM key | `NIST.SP.800-38D` 8.3 | "The total number of invocations of the authenticated encryption function shall not exceed 232, including all IV lengths and all instances of the authenticated encryption function with the given key." | A key counts its encryptions and refuses at 2^32, which the text library prints flat. Counts across instances are the operator's. |
| Loss of power | `NIST.SP.800-38D` 9.1 | "A loss of power to the module shall not cause the repetition of IVs." | No DRBG state is kept across a restart, so the next IV comes from fresh entropy. The Security Policy states it. |
| What the module documents about IVs | `NIST.SP.800-38D` 9.1 | "the documentation shall address the considerations in this section, and clearly document the responsibilities of the IT professional" | The operator rules below are in the Security Policy. |
| GCM with no plaintext | `NIST.SP.800-38D` 10 | "only the elimination of the plaintext altogether, i.e., GMAC, is considered as a distinct category of implementation" | An empty plaintext is a length GCM supports. The module makes no GMAC claim, and the Security Policy says so. |
| GHASH outside GCM | `NIST.SP.800-38D` 5.3 | "This Recommendation only approves GHASH for use within the context of GCM." | The function that exposes a bare GHASH multiplication becomes a testing interface. |
| CCM failures look alike | `NIST.SP.800-38C` 6.2 | "the implementation shall ensure that an unauthorized party cannot distinguish whether the error message results from Step 7 or from Step 10, for example, from the timing of the error message" | A malformed input does the same work as a wrong tag and returns the same error. |
| CCM with no payload | `NIST.SP.800-38C` 5.3 | "The payload may also be empty, in which case the specification degenerates to an authentication mode on the associated data." | Decryption accepts a ciphertext that is the tag alone. Step 1 of section 6.2 contradicts this sentence; see Rulings. |
| What a tag-only ciphertext holds | `NIST.SP.800-38C` B.1 | "For any purported ciphertext that is at least Tlen bits long, the rightmost Tlen bits correspond to an encrypted MAC" | As above. |
| CCM key use | `NIST.SP.800-38C` 5.1 | "The key shall be kept secret and shall only be used for the CCM mode. The total number of invocations of the block cipher algorithm during the lifetime of the key shall be limited to 261." | A key object serves one mode, counts its block-cipher calls and refuses at 2^61. |
| One CCM tag length per key | `NIST.SP.800-38C` 5.3 | "is a parameter of the mode that shall be fixed for all invocations of CCM with the given key" | A key object fixes its tag length. That the same key bytes never get a second length is the operator's rule. |
| CMAC key use | `NIST.SP.800-38B` 5.2 | "The key shall be secret and shall be used exclusively for the CMAC mode of the chosen block cipher." | As for CCM. |
| One MAC length per key | `NIST.SP.800-38B` 5.5 | "is a parameter that shall be fixed for all invocations of CMAC with the given key" | As for CCM. |
| Failed GCM verifications | `NIST.SP.800-38D` Appendix B | "should monitor and, if necessary, limit the number of unsuccessful verification attempts for each key" | An operator rule in the Security Policy. The module does not count them. |
| Failed CMAC verifications | `NIST.SP.800-38B` A.1 | "a system should limit the number of unsuccessful verification attempts for each key" | An operator rule in the Security Policy. The module does not count them. |
| CBC IVs | `NIST.SP.800-38A` Appendix C | "For the CBC and CFB modes, the IVs must be unpredictable." | The caller supplies the IV. The Security Policy states the duty and the two methods of Appendix C. |
| CTR counter blocks | `NIST.SP.800-38A` Appendix B | "The specification of the CTR mode requires a unique counter block for each plaintext block that is ever encrypted under a given key, across all messages." | The caller supplies the first counter block. The Security Policy states the duty, across messages, processes and restarts. |
| KWP lengths | `NIST.SP.800-38F` 5.3.2 | "are not required to accept plaintext/ciphertext inputs with every length that is described in Table 1" | KWP accepts plaintext up to 2^32 − 8 bytes. A longer one wraps to more than the 2^29 semiblocks Table 1 allows a ciphertext. |
| Failed unwraps | `NIST.SP.800-38F` 6.3 | "then return FAIL and stop" | An unwrap that does not verify releases nothing. |
| Secrecy of the KEK | `NIST.SP.800-38F` 5.1 | "The KEK shall be secret, i.e., disclosed only to parties that are authorized to know the protected information." | An operator rule in the Security Policy. |
| The inverse-cipher variants | `NIST.SP.800-38F` 5.1 | "If the designated cipher function for a key-wrap algorithm is chosen to be the AES decryption function, then CIPH-1K will be the AES encryption function." | KW and KWP are offered in both directions. Their citations name this clause with 6.2 or 6.3. |
| XTS, the mode | `NIST.SP.800-38E` 3 | "This Recommendation approves the XTS-AES mode as specified in that standard, subject to one additional requirement on the lengths of the data units" | XTS follows IEEE Std 1619-2007, clauses 1 to 6. Later editions are not approved. |
| One data unit length per XTS key | `NIST.SP.800-38E` 4 | "a single, fixed length for the data units that the key protects" | A key object fixes its data unit length and refuses any other. That the same key bytes never get a second length is the operator's rule. |
| Longest XTS data unit | `NIST.SP.800-38E` 4 | "The length of the data unit for any instance of an implementation of XTS-AES shall not exceed 220 AES blocks." | 2^20 blocks, which the text library prints flat: 2^24 bytes. |
| Whole bytes only | `NIST.SP.800-38E` 4 | "an implementation of XTS-AES may further restrict the length of the data units for any key" | A data unit is a whole number of bytes. |
| Equal XTS key halves | `NIST.FIPS-140-3-IG` C.I, Resolution | "The module shall check explicitly that Key_1 ≠ Key_2, regardless of how Key_1 and Key_2 are obtained." | `set_key` refuses a key whose halves are equal. |
| What the operator does for an XTS key | `NIST.FIPS-140-3-IG` C.I, Resolution | "AES-XTS is only approved for storage purposes." | The Security Policy carries the whole statement C.I prescribes, since a library cannot see either fact. |
| One key scope per XTS key | `IEEE.1619-2007` 6 | "An XTS-AES key shall not be associated with more than one key scope." | An operator rule in the Security Policy. |
| The tweak | `IEEE.1619-2007` 5.1 | "the tweak is first converted into a little-endian byte array" | The caller gives the data unit's number and the module converts it. |
| No output in the error state | `ISO.IEC.19790-2012` 7.3.3 | "All data output via the “data output” interface shall [03.07] be inhibited while performing manual entry, pre-operational self-tests, software/firmware loading and zeroisation; or when the cryptographic module is in an error state." | Every function makes the final state check, and a failed encryption leaves no ciphertext behind. |
| No verdict in the error state | `ISO.IEC.19790-2012` 7.10.1 | "The cryptographic module shall not [10.09] perform any cryptographic operations or output control and data via the control and data output interface while in an error state." | A verification makes the final state check too, so the module never vouches for data once it has failed. |
| Every copy of a key can be zeroized | `ISO.IEC.19790-2012` 7.9.7 | "A module shall [09.28] provide methods to zeroise all unprotected SSPs and key components within the module." | Keys are built where they stay. No constructor returns one by value. |
| What the Security Policy lists | `ISO.IEC.19790-2012` A.2.11 | "the approved security functions, physical ports, and logical interfaces available to the users of the cryptographic module" | ECB leaves the approved services, because the signed library does not export it. |
| Self-tests | `NIST.FIPS-140-3-IG` 10.3.A, Resolution, item 1.d | "If item (i) is self-tested, then this covers the requirements for items (ii) and (iii); if item (ii) is self-tested, it covers items (iii)." | The AES and CMAC self-tests of the modes meet and exceed the requirement for the modes. None is removed. XTS needs none of its own either; two are added so that its tweak arithmetic and ciphertext stealing run at power-up, as every other mode's code does. |
| An authenticated mode on each AES implementation | `NIST.FIPS-140-3-IG` 10.3.A, Resolution, item 1.d | "a module shall perform a CAST on at least one authenticated encryption mode for each underlying algorithm implementation (i.e. AES and Triple-DES) that is contained in the module." | The requirement is met per implementation of the AES block function: the self-test entry of each one runs an AES-256-GCM known answer on that implementation, beside its one-block encryption and decryption. The mode self-tests run at power-up on the portable implementation only, so they do not meet it for an accelerated one. |
| Key transport | `NIST.FIPS-140-3-IG` D.G | "Approved key wrapping algorithms are specified in SP 800-38F." | The Security Policy's key-transport rows for KW, KWP, GCM and CCM each cite SP 800-38F. |

## Problem

Two independent reviews of every function against FIPS 197, SP 800-38A to 38F and the Implementation Guidance found no error in the cipher, the modes or the self-tests. They found these departures around them:

1. **The Rust functions do not check the module state after the last block.** If the module fails on another thread during that block, the output or the verdict is still released. The C functions check again before each copy, except `oxi_aes_cmac_verify`.
2. **A failed encryption leaves ciphertext behind.** When the module fails partway, the Rust ECB, CBC, GCM and CCM encryptions return an error with the blocks already written still in the caller's buffer.
3. **CCM rejects a malformed input sooner than a wrong tag.** A nonce or payload length that is not valid is refused before any cipher call. SP 800-38C asks that timing not tell the two apart.
4. **The key constructors return the key by value.** The move can leave a copy of the key schedule that nothing zeroizes.
5. **ECB is listed as an approved service** that the signed library does not export.
6. **Five raw internal functions are public in production.** They expose GHASH, MixColumns, the KWP integrity check and the CMAC subkey derivation, for a timing harness.
7. **The longest KWP inputs pass a limit.** SP 800-38F Table 1 gives a plaintext limit and a ciphertext limit that disagree for the last seven lengths, and the module meets only the first.
8. **The C functions check in an order of their own,** not the one `prd/drbg.md` sets for every family. The same mistake gives a different code here than on a DRBG handle.
9. **A C constructor hands out a handle without the final state check.**
10. **The `oxicrypt` crate refuses some requests before the library has checked the module state,** and repeats GCM limits the library enforces.
11. **`aes_gcm_open_vec` returns decrypted data in a plain vector,** although the crate says the secrets it returns are zeroized when dropped.
12. **The module has no AES mode for storage encryption.** SP 800-38E approves one, XTS.
13. **The documentation is wrong in places.** The header omits codes that the functions return. Comments and self-test names cite sections that do not exist. The Security Policy names functions that do not exist and leaves out operator rules.

## User outcomes

1. **A caller that encrypts with GCM** gives a key, a module DRBG, associated data and plaintext, and receives the ciphertext, the IV and the tag. It cannot choose the IV.
2. **A caller that decrypts with GCM or CCM** receives the plaintext only if the tag verifies. From CCM, nothing in the result or its timing says whether the input was malformed or forged.
3. **A caller whose call fails** finds nothing of the result in its buffers: untouched or zeroized, in Rust and in C.
4. **A caller that keeps a key too long** gets `KeyExhausted` from GCM at 2^32 encryptions and from CCM at 2^61 block-cipher calls. It can read the count, carry it across a restart, or split it between instances.
5. **A Rust caller** sets a key where it will stay, and no module function moves it.
6. **A caller that encrypts storage** gives an XTS key, the number of a sector and the sector, and receives a ciphertext of the same length.
7. **A C caller** gets the same code for the same mistake from an AES handle as from a DRBG handle.
8. **An operator** finds every rule the modes rely on in one section of the Security Policy.

## Interfaces

### Keys, in `oxicrypt-aes` and `oxicrypt-cmac`

`GcmKey`, `CcmKey`, `CbcKey`, `CtrKey`, `KwKey` and `CmacKey` each serve one mode and take 16, 24 or 32 key bytes. None is `Clone`. `KwKey` serves KW and KWP in both cipher directions. `XtsKey` has its own section below and follows every rule of this one except the key lengths.

| Function | Contract |
|---|---|
| `new()` | An empty key. It holds no key bytes and needs no module state. |
| `set_key(&mut self, key)` on `GcmKey`, `CbcKey`, `CtrKey`, `KwKey` | Keys the object for its mode. |
| `set_key(&mut self, key, tag_len)` on `CcmKey` | `tag_len` is 8, 10, 12, 14 or 16 bytes. |
| `set_key(&mut self, key, mac_len)` on `CmacKey` | `mac_len` is 8 to 16 bytes. |
| `set_key_with_count(&mut self, key, used)` on `GcmKey`, `set_key_with_count(&mut self, key, tag_len, used)` on `CcmKey` | Starts the count at `used`, at most 2^32 for GCM and 2^61 for CCM. |
| `set_key_with_limit(&mut self, key, limit)` on `GcmKey` | Starts at 0 with a limit of `limit`, from 1 to 2^32: this instance's share. |
| `invocations()` on `GcmKey` and `CcmKey`, `tag_len()` on `CcmKey`, `mac_len()` on `CmacKey` | Read a value that is not secret. They are status output and have no gate. An empty key gives 0. |

**Setting a key, in order:** module operational, `NotOperational`; key length, `InvalidInput`; the profile admits the mode at that key size, `AlgorithmRestricted`; tag or MAC length, count or limit, `InvalidInput`. A refusal changes nothing: a key already set still works, with its count, limit and tag or MAC length as they were. After the last check the old schedule and subkeys are zeroized and the new ones are derived in place. The module state is read again after the derivation. If the module has failed, the object is left empty and `NotOperational` is returned.

These replace the constructors that return a key by value, and the hidden `new_in_place` forms, which leave a key unzeroized if the caller forgets to run its destructor. Dropping a key zeroizes its schedule and subkeys. A caller that moves a key after setting it may leave a copy at the old address. The rustdoc says so and advises setting the key where it will stay. The doctests that show a key is not `Clone` are rewritten for the new functions, each beside a copy that compiles and differs only in the line under test.

Every caller in the repository moves to `new()` and the setters: `oxicrypt-ffi`, `oxicrypt-drbg` and its `aes_gcm` example, the ACVP harness, the benchmarks, `tools/ct-validation`, `tools/quickstarts`, `playground`, `docs/usage.md`, `docs/api.md` and both LAMA manifests, which describe the new functions and name no removed one. `scripts/check-lama-coverage.ts` lists by name the functions that must open with a state check, the key constructors among them, and asserts their count. Its lists and its count follow the functions: `set_key` of `block.rs` takes the place of `new` and `expand_in_place`, and `set_key` of `cmac.rs` the place of `new`. The five lines of `docs/llm-api-manifest/coverage-baseline.txt` for `oxicrypt-aes` and `oxicrypt-cmac` (`kw_unwrap`, `kwp_unwrap`, `KW_DEFAULT_IV`, `KWP_IV_PREFIX` and `BLOCK_SIZE`) are deleted, and each item gains its manifest entry.

`EcbKey` is the hidden key of the bare block cipher under CTR_DRBG, CMAC and the self-tests. It takes the same form, `new()` and `set_key`, in place of `new`, `new_in_place`, `zeroed` and `expand_in_place`. It has no profile gate and is no service. Its `set_key` is admitted in the operational state and, on the thread that runs the power-up self-tests, during those tests (`require_self_test_started`), since the self-tests key it. `CmacKey` keeps a crate-private form with the same admission for its own self-tests. In both, the second read of the state, after the derivation, is `require_self_test_started` too. For the mode functions the final state check is in the public functions, not in the cores they share with the self-tests. CTR_DRBG's `CipherFactory::from_key` is replaced by two functions: `empty() -> Self::Cipher`, which returns a cipher that holds no key, and `set_key(cipher: &mut Self::Cipher, key: &[u8]) -> Result<(), Error>`, which keys it in place. The trait stays sealed, and the doctest that shows it cannot be implemented outside `oxicrypt-drbg` is rewritten for the new function. CTR_DRBG's output does not change.

### Mode functions, in `oxicrypt-aes` and `oxicrypt-cmac`

| Function | Contract |
|---|---|
| `gcm_encrypt(key, drbg, aad, plaintext, ciphertext_out) -> GcmSealed` | Draws a 12-byte IV from `drbg` and returns it with the 16-byte tag. |
| `gcm_decrypt(key, iv, aad, ciphertext, tag, plaintext_out)` | Verifies the tag, then decrypts. |
| `ccm_encrypt(key, nonce, aad, plaintext, ciphertext_out, tag_out)` | The caller supplies a nonce that is unique under the key. |
| `ccm_decrypt(key, nonce, aad, ciphertext, tag, plaintext_out)` | Verifies the tag, then decrypts. |
| `cbc_encrypt`, `cbc_decrypt` `(key, iv, input, output)` | Whole blocks, at least one. The caller supplies the IV. |
| `ctr(key, counter, input, output)` | Encrypts or decrypts. The counter block increments as a 128-bit integer. |
| `kw_wrap`, `kw_unwrap`, `kwp_wrap`, `kwp_unwrap`, and the same four with `_inverse` | Key wrap. KWP returns the length it wrote. |
| `cmac(key, message, mac_out)`, `cmac_verify(key, message, mac)` | The tag, and its check without an early exit. |

Signatures do not change. `GcmKey` encryption still reserves its invocation before the IV is drawn, and a failed encryption keeps the reservation.

**Every mode function, in order:** module operational; the key is set, or `InvalidInput`; the profile admits the mode; the buffer and length checks; for `gcm_encrypt` the DRBG's strength; the invocation count, `KeyExhausted`; the operation; the final state check; return.

**Failure.** Any error after the first byte is written zeroizes the output, in both directions and for every mode. That covers a block refused partway and a refusal by the final state check. It includes `ccm_encrypt`'s tag and `cmac`'s MAC. `gcm_encrypt` returns no IV or tag then. `cmac_verify`, `gcm_decrypt`, `ccm_decrypt` and the four unwraps return `NotOperational` in place of either verdict, so the check is made before a mismatch is returned as well as before a success.

**CCM decryption of a malformed input.** A nonce outside 7 to 13 bytes, or a ciphertext too long for the nonce's length field, gets the same treatment as a wrong tag. The count is charged the same amount, the same number of block-cipher calls is made over the same lengths, and the call returns `TagMismatch`. The pass runs with a fixed 7-byte nonce, whose length field holds every length. Its result is discarded: the call returns `TagMismatch`, and writes no plaintext, even when the tag verifies under that substitute nonce. A `tag` or `plaintext_out` buffer of the wrong size is the caller's own mistake and keeps its own error, `InvalidTagLength` or `LengthMismatch`.

**KWP lengths.** The plaintext is 1 to 2^32 − 8 bytes and the ciphertext 16 to 2^32. An empty plaintext, a ciphertext under 16 bytes or one that is not a multiple of 8 is `LengthMismatch`, checked first. A plaintext over the limit, or a ciphertext over it that is a multiple of 8, is `InvalidPayloadLength`, as it is for KW. The length function uses checked arithmetic, so a wrapped length that does not fit in a 32-bit `usize` is the same error. On a 32-bit target the largest plaintext length the length function accepts is therefore 2^32 − 16 bytes, a ciphertext length of 2^32 does not fit in a `usize`, and a buffer stays under the `isize::MAX` bound of step 1.

**One home for each limit.** The GCM, CCM, KW, KWP and XTS length limits, and the KWP wrapped length, are each computed in one function in `oxicrypt-aes`. The C interface calls it. Today `aes.rs` carries a second copy of each. The `oxicrypt` crate depends on no module crate, so it keeps one constant of its own, the GCM text limit, for the two methods that allocate.

### XTS

XTS is new. It encrypts data on storage devices, where the ciphertext must be as long as the plaintext. It gives confidentiality only: decryption cannot tell that data was changed, and returns whatever the key makes of it. **It is the last piece of this family's build.** Nothing else here depends on it, so a release can ship without it.

A **data unit** is the piece of storage encrypted by one call, usually a sector. A **key scope** is the run of data units one key encrypts: the number of the first, their one length, and how many there are. Their numbers are consecutive.

| Function | Contract |
|---|---|
| `XtsKey::new()`, `set_key(&mut self, key, data_unit_len)` | `key` is Key_1 followed by Key_2, 32 bytes for XTS-AES-128 or 64 for XTS-AES-256. `data_unit_len` is 16 to 2^24 bytes. |
| `data_unit_len()` on `XtsKey` | Reads the length back. An empty key gives 0. |
| `xts_encrypt(key, data_unit, input, output)`, `xts_decrypt(key, data_unit, input, output)` | One data unit. `data_unit` is its number, a `u128`. |
| `oxi_aes_xts_key_new(key, key_len, data_unit_len, out)`, `oxi_aes_xts_key_free(key)` | The handle `OxiAesXtsKey`, which fits the other key handles. |
| `oxi_aes_xts_encrypt(key, data_unit, input, len, out)`, `oxi_aes_xts_decrypt(key, data_unit, input, len, out)` | `data_unit` is the number as 16 bytes, least significant first. |
| `Module::aes_xts_key`, `aes_xts_encrypt`, `aes_xts_decrypt` in the `oxicrypt` crate | The same, with `data_unit` as a `u128`. |

**Setting a key** follows the order of the other keys. Equal halves are refused with `InvalidInput`, after the profile check and with the other checks on the key's parameters. The comparison reads every byte. Key_1 is expanded for both cipher directions and Key_2 for the forward one.

**The services** are `Aes128Xts = 77` and `Aes256Xts = 87`. Key lengths map to them directly: there is no XTS-AES-192. The CNSA profiles admit XTS-AES-256, as they do every AES-256 mode, and refuse XTS-AES-128. The unrestricted profile admits both.

**An operation** follows the order of every mode function. An input that is not `data_unit_len` bytes, or an output of another size, is `LengthMismatch = 23`. A data unit that is not a multiple of 16 bytes uses ciphertext stealing, with the last two pieces in the order of IEEE Std 1619-2007 §5.3.2 and not swapped. The final state check, the zeroized output on failure, the staged C output and the refusal of overlapping buffers apply as they do to CBC. In C `data_unit` is a required pointer. The tweak, the working block and the stolen bytes are zeroized on every path, and the multiplication by α has no branch on the tweak.

The module accepts XTS keys and does not generate them. A caller that wants one draws Key_1 and Key_2 from a module DRBG in two separate requests.

**Self-tests.** Two join the AES group: one XTS-AES-256 encryption and one decryption, each with a partial last block. With them the group holds 33 algorithm self-tests. Its total is those plus one per entry of `oxicrypt_aes::IMPLEMENTATIONS`, and every statement of a self-test total reads that way, by the rule of Counts in `prd/module.md`.

### Accelerated implementations

The operations of `oxicrypt-aes` with more than one implementation are the AES block function, whose dispatch sites are `encrypt_block_with` and `decrypt_block_with` in `block.rs`, and the GHASH multiplication, whose dispatch site is `gf_mul` in `modes.rs`. The rules they follow are those of `prd/module.md` ("Dispatch, probes and self-tests: the rules every family follows"); this section states only what is AES's own.

| Operation | Implementations, in dispatch order | List name and module of each accelerated one |
|---|---|---|
| AES block encryption and decryption | AES-NI; portable | `aes-ni`, `oxicrypt_aes_accel::aes_ni` |
| GHASH multiplication | Carry-less multiplication; portable (`gf_mul_portable`) | `pclmul`, `oxicrypt_aes_accel::pclmul` |

- **Use of the setting.** Each dispatch site follows the rule of `prd/module.md`. The module-state checks the sites make today stay where they are.
- **The list.** `oxicrypt_aes::IMPLEMENTATIONS` holds one entry for each implementation the table names, in its order.
- **The modules.** `aes_ni` holds `available`, `tested`, `self_test` and the serving functions `encrypt_block` and `decrypt_block`; `pclmul` holds the same three and the serving function `ghash_mul`. The serving functions keep the parameters of the crate-level `encrypt_block`, `decrypt_block` and `ghash_mul`, which they replace, as `aes_ni::available` and `pclmul::available` replace `aes_block_available` and `ghash_available`.
- **Probes.** `aes_ni::available` requires the SSE2 and AES bits of CPUID leaf 1. `pclmul::available` requires the PCLMULQDQ, SSSE3 and SSE2 bits of the same leaf. Neither makes an operating-system check: the instructions use only the SSE register state, which every x86-64 operating system saves and restores. Each decision is the pure function of the words read that `prd/module.md` requires.
- **Self-tests.** `oxicrypt_aes::KATS` gains one entry per listed implementation:

| Entry | What it runs |
|---|---|
| AES block, one entry per implementation | Two known answers on the implementation under test. The vector of the AES-256 one-block self-test: the entry expands the key with the crate's key schedule, calls the implementation's block encryption and block decryption and compares both results, which tests the inverse cipher. Then the vector of the AES-256-GCM self-test (McGrew-Viega test case 15), encrypted and decrypted by the crate-private cores below with the implementation's block encryption and the portable multiplication; ciphertext, tag and recovered plaintext are compared. |
| GHASH multiplication, one entry per implementation | The same AES-256-GCM vector, encrypted and decrypted by the same cores with the multiplication under test and the portable block encryption. Ciphertext, tag and recovered plaintext are compared. |

- **The cores.** `gcm_encrypt_core` and `gcm_decrypt_core` are crate-private and generic over the block cipher. They gain the multiplication as a parameter. The GCM services call them with the key type whose block calls go through the dispatch sites and with `gf_mul`; each entry calls them with a crate-private block cipher that runs one named implementation and with one named multiplication. The mode code a caller reaches is therefore the code the entries run, and its working values are wiped as they are today.
- **Zeroization.** `aes_ni` and `pclmul` follow the rule of `prd/module.md`: the round keys that the block decryption derives, the byte-reversed hash subkey and block, and the temporaries of the multiplication are held in an aggregate zeroized on every path, with `zeroize_m128`. `oxicrypt-aes-accel` gains a dependency on `oxicrypt-zeroize`.
- **Feature.** The cargo feature `accel-aes` of `oxicrypt-aes` is removed and the dependency on `oxicrypt-aes-accel` is unconditional. The oracle test modules that the feature gated, in `block.rs` and `modes.rs`, compile in every test build.
- **Cost.** The throughput cases of Numbers are run with the setting off and with it on, before and after the change, and recorded with them.
- **Algorithm testing.** `prd/module.md` states how the ACVP harness runs every AES vector set under both settings.

**Documents and checks that count the functions.** `docs/c-api-design.md` names `OxiAesXtsKey` among the handle types and states 38 `oxi_aes_*` functions. The row checks of the C integration `Makefile`, and the cases `test_buffer_contract` and `test_key_handle_kind_checked` they read, cover the four new functions: the constructor and the two operations join `test_buffer_contract`, which then has 31 rows, and the two operations and the free join `test_key_handle_kind_checked`, which then has 28. `oxicrypt/tests/pins.rs` holds 38 AES symbols and 361 header functions. The guard sweep of `scripts/check-lama-coverage.ts` lists the two operations as service-gated, and its count is 164.

**ACVP.** The harness registers `ACVP-AES-XTS` revision 2.0: both directions, key lengths 128 and 256, payloads of 128 to 65,536 bits in steps of 8, the data unit equal to the payload, and the tweak as a number and as hexadecimal. A hexadecimal tweak is 16 bytes, read least significant first.

### Testing interfaces

`ecb_encrypt` and `ecb_decrypt`, `mix_columns_internal`, `inv_mix_columns_internal`, `ghash_mul_portable_internal`, `kwp_check_internal` and `subkeys_from_l_internal` compile only under `testing-interfaces`, a new default-off feature of `oxicrypt-aes` and `oxicrypt-cmac`. The ACVP harness, the benchmarks and `tools/ct-validation` turn it on. ECB keeps its ACVP tests, which CTR_DRBG's validation relies on, and its self-tests. Each of the seven has a doctest in the form `oxicrypt-drbg` uses for its testing interfaces: it fails to compile under the default features, with its error code named, and compiles with the feature on.

A test that needs a stand-in generator implements `Rbg` by naming the hidden marker `NotApprovedOutsideWorkspaceSealed`, and only under `cfg(test)`, under `fault-injection` or in a `tests/` directory, as `prd/drbg.md` rules. The benchmarks, the examples and `tools/ct-validation` draw from a module DRBG.

### The C interface

The 34 existing `oxi_aes_*` functions keep their names and signatures: nine constructors, six free functions, two count queries and seventeen operations. Any number of threads may use one key handle at once, except `_key_free`, which needs exclusive use. Freeing a handle of another mode frees nothing.

**Order of checks,** adopted from `prd/drbg.md`, section "The C interface":

1. A required pointer that is NULL returns `NullPointer = 10`. A handle of another mode, an optional pointer that is NULL with a non-zero length, a length above `isize::MAX`, a range that passes the end of the address space, or an overlap between an output or a handle and any other range returns `InvalidInput = 5`. The handle's mode is read before its contents are used. The required pointers are the key and DRBG handles, the key bytes, and every buffer of fixed size: `iv`, the CTR counter, `data_unit`, `tag`, `mac`, `iv_out`, `tag_out`, `written`, and the `out` of a constructor or count query. Every other pointer is optional, the CCM nonce included, so a NULL nonce of length 0 on `oxi_aes_ccm_open` is a malformed input.
2. The module is operational, or `NotOperational = 1`.
3. The profile admits the mode at the key's size, or `AlgorithmRestricted = 6`. A constructor checks the key length first, `InvalidInput = 5`, because the length selects the service. Only a constructor can be refused at this step through the C interface: a key handle exists only if the profile admitted it, and the profile cannot change. The Rust function an operation calls makes the check all the same.
4. On `oxi_aes_gcm_seal`, the DRBG is admitted by the profile, belongs to this process and is not in use: `AlgorithmRestricted = 6`, `InvalidInput = 5`, `Busy = 32`. `RbgTooWeak = 31` cannot occur: the IV needs 96 bits of strength and every DRBG handle has at least 128.
5. The inputs are valid for the mode. GCM: `InvalidPayloadLength = 26`, then `InvalidAadLength = 27`. CCM seal: `InvalidNonceLength = 24`, then `26`. CCM's AAD limit is above `isize::MAX`, so step 1 refuses a longer AAD with `5` and no CCM function returns `27`. CBC: `26` for an empty input, then `NotBlockAligned = 20`. KW and KWP: `LengthMismatch = 23`, then `26`, and for a KWP wrap then `BufferTooSmall = 11`. XTS: `23`. A constructor checks the tag or MAC length, count or limit, and for XTS the data unit length and the equal halves, here, `InvalidInput = 5`.
6. The operation: `Internal = 255` when memory runs out, `KeyExhausted = 34`, `Uninstantiated = 8`, `Busy = 32`, `EntropyUnavailable = 33`, `TagMismatch = 22`. This `Busy` comes from the DRBG reseeding itself. It costs one invocation of the key, which the `Busy` of step 4 does not, and the header says so. A KWP unwrap returns `BufferTooSmall = 11` only after the key has verified.

An operation allocates nothing before step 6. A constructor allocates after steps 1 and 2 and builds the key in that allocation, so it returns `255` before the key-length code and the codes of steps 3 and 5. Two conditions of one step that cannot hold in one call have no order: an empty CBC input and one that is not block-aligned, or the DRBG codes of step 6.

The `# Check order` section at the head of `crates/oxicrypt-ffi/src/aes.rs` states these six steps and no other order. The tests that hold today's code for an optional NULL pointer with a length move to `5` with it: the rows of the `c-integration` case `test_buffer_contract` and the unit tests of `aes.rs`, `null_with_length_returns_10` among them.

A count query applies steps 1 and 2. A key exists only if the profile admitted it, and the profile cannot change.

Output is staged and copied only on success, after the state is read again. If a later copy is refused, the earlier ones are zeroized. A constructor reads the state again before it writes `*out`; if the module has failed it zeroizes and frees the allocation, leaves `*out` unchanged and returns `1`. `oxi_aes_cmac_verify` gets the check from `cmac_verify`.

The header states for every function each code it can return, `AlgorithmRestricted = 6`, `EntropyUnavailable = 33` and `Internal = 255` included, in the order above. Each AES and CMAC entry of `docs/llm-api-manifest/llm-api.yaml` lists the same errors in the same order as the header or rustdoc of its function. Its general statement that a failed unwrap leaves `out` unwritten gains the exception for a refused later copy.

### The `oxicrypt` crate

Every C function has its method already. Three things change.

- A method checks only what the C signature cannot carry: that an output, a tag or a MAC has the size the library will write or read. Before it refuses for that reason it asks the library for the module state, so a module that is not operational is reported first.
- The GCM limits are the library's to check. `aes_gcm_seal_vec` and `aes_gcm_open_vec` still check the text limit before they allocate, and they too ask for the module state before they refuse.
- `aes_gcm_open_vec` returns `Plaintext`, a heap buffer that is zeroized when dropped, with `as_bytes()`.
- A key constructor passes the key slice's own pointer, never NULL. The key is a required pointer in C, and an empty key stays `InvalidInput`, reported after the module state.

## States and transitions

| State | Event | Result |
|---|---|---|
| Module not operational | any service call | `NotOperational`; no key is used and no output written |
| Key empty | a mode function | `InvalidInput`; output untouched |
| Key empty | `set_key` succeeds | key set, count at 0 or `used` |
| Key set | `set_key` is refused | unchanged; the old key still works |
| Key set | `set_key` succeeds | the old schedule zeroized, the new key set |
| Key set | the module fails while the schedule is derived | key empty; `NotOperational` |
| GCM count below its limit | `gcm_encrypt` | one invocation reserved, then the IV is drawn |
| GCM count at its limit | `gcm_encrypt` | `KeyExhausted`; nothing drawn or written; it stays exhausted |
| CCM count would pass 2^61 | either direction | `KeyExhausted`; nothing done |
| Module fails during an operation | the next block, or the final state check | output zeroized; `NotOperational`; the count stays spent |
| Process forked | child uses an inherited key | it works, with its own copy of the count; the operator sums the counts |
| Process forked | child seals with an inherited DRBG | refused, as `prd/drbg.md` states, before an invocation is spent in C |

## Failure paths

| Failure | Caller's data | Result |
|---|---|---|
| GCM tag does not verify | output untouched | `TagMismatch` / `22` |
| CCM tag does not verify, or nonce or ciphertext length not valid | output untouched | `TagMismatch` / `22`, after the same work |
| KW or KWP integrity check fails | output zeroized in Rust, untouched in C | `TagMismatch` / `22` |
| CMAC does not verify | nothing written | `TagMismatch` / `22` |
| A block is refused partway | output zeroized in Rust, untouched in C | `NotOperational` / `1` |
| The final state check is refused | output zeroized in Rust, untouched in C | `NotOperational` / `1` |
| The state changes between two copies of one C call | earlier copies zeroized, later ones untouched | `1` |
| The DRBG gives no IV | output untouched | the DRBG's own error; one invocation spent |
| XTS key with equal halves, or a data unit length outside the limits | a key already set in Rust still works; `*out` untouched in C | `InvalidInput` / `5` |
| Stored XTS data was changed | the decryption of what was read | success: XTS does not detect it |
| Wrong buffer size | output untouched in Rust, except that the four unwraps zeroize it; zeroized by the `oxicrypt` crate | `LengthMismatch` or `InvalidTagLength`; `NotBlockAligned` for CBC and ECB |
| Out of memory in C | output and `*out` untouched | `Internal = 255` |

## Numbers

| Number | Value | Derivation | Load it is sized for |
|---|---|---|---|
| GCM IV | 12 bytes, all random | IG C.H Scenario 2, at least 96 bits; SP 800-38D §8.2.2 | one encryption |
| DRBG strength for the IV | at least 96 bits | the IV's length | every module DRBG has 128 or more |
| GCM encryptions per key | 2^32 | SP 800-38D §8.3 | one key, all instances |
| GCM text | 2^36 − 32 bytes | 2^39 − 256 bits, SP 800-38D §5.2.1.1 | one call |
| GCM AAD | 2^61 − 1 bytes | 2^64 − 1 bits, SP 800-38D §5.2.1.1 | one call |
| GCM tag | 16 bytes | SP 800-38D §5.2.1.2, the longest | one encryption |
| CCM nonce | 7 to 13 bytes | SP 800-38C A.1 | one message |
| CCM tag | 8, 10, 12, 14 or 16 bytes | SP 800-38C A.1, less the two lengths under 64 bits, which Appendix B admits only with analysis | one key |
| CCM payload | under 2^(8(15 − n)) bytes for a nonce of n | SP 800-38C A.1 | one message |
| CCM AAD | 2^64 − 2^16 − 1 bytes | SP 800-38C A.1 allows up to 2^64 − 1; the margin keeps the formatted length in 64 bits | one message |
| CCM block-cipher calls per key | 2^61 | SP 800-38C §5.1 | one key, both directions, failures included |
| CCM calls charged per decryption | 2, plus AAD blocks, plus 3 for each payload block | the MAC pass makes 2 for each payload block and the output pass 1; a refused input makes no output pass, so it uses 1 fewer for each block than it is charged | one decryption, malformed or not |
| KW plaintext, ciphertext | 2 to 2^54 − 1 and 3 to 2^54 semiblocks | SP 800-38F Table 1 | one wrapped key |
| KWP plaintext | 1 to 2^32 − 8 bytes | the longest whose ciphertext is 2^29 semiblocks, SP 800-38F Table 1 | one wrapped key |
| XTS data unit | 16 to 2^24 bytes, whole bytes | at least 128 bits, IEEE Std 1619-2007 §5.1; at most 2^20 blocks, SP 800-38E §4 | one sector or larger storage block |
| XTS data unit number | 0 to 2^128 − 1 | IEEE Std 1619-2007 §5.3.1, a 128-bit tweak | any storage address |
| XTS key scope | 2^44 blocks, 2^36 recommended; not enforced | the draft of SP 800-38E Revision 1; the approved text sets no limit | one key, stated to the operator |
| XTS block-cipher calls | 1, plus 1 for each block or part of one | IEEE Std 1619-2007 §5.3.2 | one data unit |
| CMAC length | 8 to 16 bytes | SP 800-38B A.2 | one key |
| CMAC messages per key | 2^48, not enforced | SP 800-38B Appendix B, a recommendation | one key, stated to the operator |
| Throughput budget | within 3 percent of the parent commit | chosen, to catch an unintended cost; the change adds one atomic read to each call | GCM encryption of 64 bytes and of 16 KiB |

## Platform behaviour relied on

| Behaviour | Confirmed by |
|---|---|
| A 64-bit atomic compare-and-swap exists on every target | the `i686` job of CI, which builds `oxicrypt-aes` for a 32-bit target and runs its KWP length tests there |
| `black_box` keeps the masks of GHASH, MixColumns and the CMAC doubling from being compiled back into branches | `tools/ct-validation`, targets `ghash`, `aes_gmul` and `cmac_subkey`, on the machine that runs it; not guaranteed by the compiler |
| A volatile write is not optimised away | `oxicrypt-zeroize`, and the wipe counters of the two crates under `fault-injection` |

The S-box is a table indexed by secret bytes. It is the one memory access in the portable code that depends on a secret. FIPS 140-3 Level 1 does not require resistance to the cache timing it allows, and the crate documentation and the Security Policy state it.

## Parity with the existing surface

The last column says what this change does with each function. "Test-only" functions compile only under `fault-injection`. The "Shared check order" column is the order of `prd/drbg.md` and applies to C functions.

| Function | Pointer and length checks | Ranges disjoint | Shared check order | Approved-service gate first | Input bounds before any work | Verify before release | Final state check | Output zeroized or untouched on failure | Intermediates zeroized | No secret by value | Error order documented | Rust counterpart | Disposition |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `new`, `new_with_count`, `new_with_limit` (`GcmKey`), `new` (`CbcKey`, `CtrKey`, `KwKey`) | n/a | n/a | n/a | Y | Y | n/a | n/a | Y | Y | N | Y | n/a | in scope |
| `new`, `new_with_count` (`CcmKey`), `new` (`CmacKey`) | n/a | n/a | n/a | Y | Y | n/a | n/a | Y | Y | N | N | n/a | in scope |
| `new_in_place`, `new_with_count_in_place`, `new_with_limit_in_place` (`GcmKey`), `new_in_place` (`CbcKey`, `CtrKey`, `KwKey`) | n/a | n/a | n/a | Y | Y | n/a | n/a | Y | Y | Y | Y | n/a | replaced by `set_key` |
| `new_in_place`, `new_with_count_in_place` (`CcmKey`), `new_in_place` (`CmacKey`) | n/a | n/a | n/a | Y | Y | n/a | n/a | Y | Y | Y | N | n/a | in scope, replaced by `set_key` |
| `new` (`EcbKey`) | n/a | n/a | n/a | n/a | Y | n/a | n/a | Y | Y | N | Y | n/a | in scope |
| `new_in_place`, `expand_in_place`, `zeroed` (`EcbKey`) | n/a | n/a | n/a | n/a | Y | n/a | n/a | Y | Y | Y | Y | n/a | replaced by `set_key` |
| `new` (all key types), new form | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | Y | n/a | n/a | consistent |
| `set_key` (`EcbKey`), new | n/a | n/a | n/a | n/a | Y | n/a | Y | Y | Y | Y | Y | n/a | consistent |
| `set_key` (the six mode keys), `set_key_with_count` (`GcmKey`, `CcmKey`), `set_key_with_limit` (`GcmKey`), new | n/a | n/a | n/a | Y | Y | n/a | Y | Y | Y | Y | Y | n/a | consistent |
| `data_unit_len` (`XtsKey`), new | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | Y | n/a | n/a | consistent |
| `xts_encrypt`, `xts_decrypt`, and `set_key` (`XtsKey`), new | n/a | n/a | n/a | Y | Y | n/a | Y | Y | Y | Y | Y | n/a | consistent |
| `oxi_aes_xts_key_new`, `oxi_aes_xts_encrypt`, `oxi_aes_xts_decrypt`, new | Y | Y | Y | Y | Y | n/a | Y | Y | Y | Y | Y | Y | consistent |
| `oxi_aes_xts_key_free`, new | Y | n/a | n/a | n/a | n/a | n/a | n/a | n/a | Y | Y | n/a | Y | consistent |
| `aes_xts_key`, `aes_xts_encrypt`, `aes_xts_decrypt`, new | n/a | n/a | n/a | Y | Y | n/a | Y | Y | Y | Y | Y | n/a | consistent |
| `invocations` (`GcmKey`, `CcmKey`), `tag_len` (`CcmKey`), `mac_len` (`CmacKey`) | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | Y | n/a | n/a | consistent |
| `ecb_encrypt` | n/a | n/a | n/a | Y | Y | n/a | N | N | Y | Y | Y | n/a | in scope |
| `ecb_decrypt` | n/a | n/a | n/a | Y | Y | n/a | N | Y | Y | Y | Y | n/a | in scope |
| `cbc_encrypt`, `gcm_encrypt` | n/a | n/a | n/a | Y | Y | n/a | N | N | Y | Y | Y | n/a | in scope |
| `ccm_encrypt` | n/a | n/a | n/a | Y | Y | n/a | N | N | Y | Y | N | n/a | in scope |
| `cbc_decrypt`, `ctr`, `kwp_wrap`, `kwp_wrap_inverse`, `cmac` | n/a | n/a | n/a | Y | Y | n/a | N | Y | Y | Y | Y | n/a | in scope |
| `kw_wrap`, `kw_wrap_inverse` | n/a | n/a | n/a | Y | Y | n/a | N | Y | Y | Y | N | n/a | in scope |
| `gcm_decrypt` | n/a | n/a | n/a | Y | Y | Y | N | Y | Y | Y | Y | n/a | in scope |
| `ccm_decrypt` | n/a | n/a | n/a | Y | N | Y | N | Y | Y | Y | Y | n/a | in scope |
| `kw_unwrap`, `kw_unwrap_inverse`, `kwp_unwrap`, `kwp_unwrap_inverse` | n/a | n/a | n/a | Y | Y | N | N | Y | Y | Y | N | n/a | in scope |
| `cmac_verify` | n/a | n/a | n/a | Y | Y | n/a | N | n/a | Y | Y | Y | n/a | in scope |
| `mix_columns_internal`, `inv_mix_columns_internal`, `ghash_mul_portable_internal`, `kwp_check_internal`, `subkeys_from_l_internal` | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | Y | Y | Y | n/a | becomes a testing interface |
| `mode_error_variants` | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | Y | n/a | n/a | consistent |
| `aes_block_available`, `ghash_available` | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | Y | n/a | n/a | replaced by `aes_ni::available` and `pclmul::available` |
| `encrypt_block`, `decrypt_block`, `ghash_mul` (`oxicrypt-aes-accel`) | n/a | n/a | n/a | n/a | Y | n/a | n/a | Y | N | Y | n/a | n/a | in scope |
| New: the modules `oxicrypt_aes_accel::aes_ni` and `oxicrypt_aes_accel::pclmul`, each with `available`, `tested`, its serving functions and `self_test` | n/a | n/a | n/a | n/a | Y | n/a | n/a | Y | Y | Y | n/a | n/a | consistent |
| `schedule_wipes`, `error_after_next_expansion` | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | Y | n/a | n/a | test-only |
| `fail_at`, `reached`, `schedule_is_zero` (the `seam` module of `oxicrypt-aes`) | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | Y | n/a | n/a | test-only |
| `check_cbc_len`, `check_gcm_lengths`, `check_ccm_lengths`, `check_xts_len`, `check_kw_plaintext_len`, `check_kw_ciphertext_len`, `check_kwp_ciphertext_len`, `kwp_wrapped_len` (hidden length checks that read lengths and no key) | n/a | n/a | n/a | n/a | Y | n/a | n/a | n/a | n/a | Y | Y | n/a | consistent |
| Dispatch sites `encrypt_block_with`, `decrypt_block_with`, `gf_mul` | n/a | n/a | n/a | Y | n/a | n/a | n/a | n/a | Y | Y | n/a | n/a | consistent, reads the acceleration setting |
| New: the implementation self-test entries of "Accelerated implementations" and `IMPLEMENTATIONS` | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | Y | Y | n/a | n/a | consistent |
| `oxi_aes_gcm_key_new`, `oxi_aes_gcm_key_new_with_count`, `oxi_aes_gcm_key_new_with_limit`, `oxi_aes_ccm_key_new`, `oxi_aes_ccm_key_new_with_count`, `oxi_aes_cbc_key_new`, `oxi_aes_ctr_key_new`, `oxi_aes_kw_key_new`, `oxi_aes_cmac_key_new` | Y | Y | N | Y | Y | n/a | N | Y | Y | Y | N | Y | in scope |
| `oxi_aes_gcm_key_invocations`, `oxi_aes_ccm_key_invocations` | Y | Y | N | Y | n/a | n/a | Y | Y | n/a | Y | Y | Y | in scope |
| `oxi_aes_gcm_key_free`, `oxi_aes_ccm_key_free`, `oxi_aes_cbc_key_free`, `oxi_aes_ctr_key_free`, `oxi_aes_kw_key_free`, `oxi_aes_cmac_key_free` | Y | n/a | n/a | n/a | n/a | n/a | n/a | n/a | Y | Y | n/a | Y | consistent |
| `oxi_aes_gcm_seal`, `oxi_aes_ccm_seal`, `oxi_aes_cbc_encrypt`, `oxi_aes_cbc_decrypt`, `oxi_aes_ctr`, `oxi_aes_kw_wrap`, `oxi_aes_kw_wrap_inverse`, `oxi_aes_kwp_wrap`, `oxi_aes_kwp_wrap_inverse`, `oxi_aes_cmac` | Y | Y | N | Y | Y | n/a | Y | Y | Y | Y | N | Y | in scope |
| `oxi_aes_gcm_open`, `oxi_aes_kw_unwrap`, `oxi_aes_kw_unwrap_inverse`, `oxi_aes_kwp_unwrap`, `oxi_aes_kwp_unwrap_inverse` | Y | Y | N | Y | Y | Y | Y | Y | Y | Y | N | Y | in scope |
| `oxi_aes_ccm_open` | Y | Y | N | Y | N | Y | Y | Y | Y | Y | N | Y | in scope |
| `oxi_aes_cmac_verify` | Y | Y | N | Y | Y | n/a | N | n/a | Y | Y | N | Y | in scope |
| `aes_gcm_key`, `aes_gcm_key_with_count`, `aes_gcm_key_with_limit`, `aes_ccm_key`, `aes_ccm_key_with_count`, `aes_cbc_key`, `aes_ctr_key`, `aes_kw_key`, `aes_cmac_key` | n/a | n/a | n/a | Y | Y | n/a | N | Y | n/a | Y | N | n/a | in scope |
| `aes_gcm_invocations`, `aes_ccm_invocations` | n/a | n/a | n/a | Y | n/a | n/a | Y | Y | n/a | Y | N | n/a | in scope |
| `aes_gcm_seal`, `aes_gcm_seal_vec`, `aes_ccm_seal`, `aes_cbc_encrypt`, `aes_cbc_decrypt`, `aes_ctr`, `aes_kw_wrap`, `aes_kw_wrap_inverse`, `aes_cmac` | n/a | n/a | n/a | N | Y | n/a | Y | Y | Y | Y | N | n/a | in scope |
| `aes_gcm_open`, `aes_kw_unwrap`, `aes_kw_unwrap_inverse` | n/a | n/a | n/a | N | Y | Y | Y | Y | Y | Y | N | n/a | in scope |
| `aes_gcm_open_vec` | n/a | n/a | n/a | N | Y | Y | Y | Y | N | Y | N | n/a | in scope |
| `aes_ccm_open` | n/a | n/a | n/a | N | N | Y | Y | Y | Y | Y | N | n/a | in scope |
| `aes_kwp_wrap`, `aes_kwp_wrap_inverse` | n/a | n/a | n/a | Y | Y | n/a | Y | Y | Y | Y | N | n/a | in scope |
| `aes_kwp_unwrap`, `aes_kwp_unwrap_inverse` | n/a | n/a | n/a | Y | Y | Y | Y | Y | Y | Y | N | n/a | in scope |
| `aes_cmac_verify` | n/a | n/a | n/a | N | Y | n/a | N | n/a | Y | Y | N | n/a | in scope |

## Memory safety and verification

| Check | Target | What it shows | Disposition |
|---|---|---|---|
| `SAFETY` comments | `aes.rs` and `oxicrypt-aes-accel` | every `unsafe` block states why its contract holds; `clippy::undocumented_unsafe_blocks` reports none in these files | in scope |
| Kani | the single length-limit functions; the KWP integrity check; the GCM and CTR counter increments; the CMAC doubling; CCM's first block and counter blocks; `write_all`; `span` | `span` returns `NullPointer` for a required NULL pointer, `InvalidInput` for an optional NULL pointer with a length, for a length above `isize::MAX` and for a range that passes the end of the address space, and accepts every other range unchanged; each limit function accepts exactly the lengths this document states, for every `usize`, and every accepted length is one the standard allows; the integrity check finds no fault exactly when SP 800-38F Algorithm 6 would accept, for padded plaintext of 8, 16 and 24 bytes; the increments and the doubling equal their integer definitions for every block; the CCM blocks decode to the nonce, lengths and counter they were built from, for every nonce and tag length offered and every payload length and counter the length field holds; `write_all` leaves every buffer untouched or zero after a refused copy, for three buffers of up to 16 bytes | in scope |
| Fuzzing | the 34 `oxi_aes_*` functions | no crash, no access outside the buffers passed, and only the documented codes, over random sequences of calls, NULLs, lengths, overlaps and handles of the wrong mode. The target calls `oxi_init`, so it runs signed, from a script of the form of `run-drbg-handles.sh` | in scope |
| Miri | the unit tests of `oxicrypt-aes`, `oxicrypt-cmac` and `aes.rs` | no undefined behaviour on the paths they run; tests that start a child process are skipped by name. The `aes.rs` tests run one in each process with `fault-injection`, as the DRBG tests of `oxicrypt-ffi` do, and their setup installs the fixed seed draw those tests use, since Miri cannot run the entropy source | in scope |

With XTS the same checks cover its functions: its four C functions join the fuzz target, its tests run under Miri, and Kani proves its length limits and that its multiplication by α equals the definition of IEEE Std 1619-2007 §5.2 for every block.

**Tests that can pass on broken code.** Four tests or checks of today's code are strengthened (issue #318). The test of the C result codes compares each `ModeError` variant with its own expected code, and not only with the others. CI requires a `PASS` line for every test of this family that exists only under `fault-injection`, the new ones included, so a test that stops being compiled fails the build. The key-wrap wipe test asserts only over bytes that exist. The encoding of the length of CCM's associated data becomes a function of its own, so that Miri can test its six-byte form without 65 KB of data.

A Kani proof shows that a result is correct. It does not show that code runs in constant time. The shared overlap check is proved under `prd/drbg.md`. Its proof of `span` asserts today's codes, and is rewritten for the codes of step 1.

The `compile_fail` doctests of `oxicrypt-aes`, `oxicrypt-cmac` and `oxicrypt-drbg` each name an error code, which only nightly rustdoc compares. The 13 testing-interface doctests of `oxicrypt-drbg` name none today and gain theirs in this change. CI runs the doctests of those three crates and of `oxicrypt-module`, which holds the `Rbg` one, on nightly: each package by itself, under the default features and, for the three that have it, again with `testing-interfaces`, so that a doctest that fails for the wrong reason is caught by its feature-on half.

## Comments

Every source file this change touches meets the **Comments** rules of `AGENTS.md` when the change lands, over the whole file and not only its changed lines. A comment that is none of the kinds those rules list is removed. A comment that claims a property is backed by a test that fails without it, says that the property is unproven, or is removed.

Known corrections: the CMAC self-test names and comments cite examples in SP 800-38B Appendix D, and the AES ones cite FIPS 197 Appendix C; both documents now refer the reader to NIST's published example values, and the names say that. The S-box comments cite FIPS 197 figures that are now Tables 4 and 6. The inverse-cipher key-wrap functions cite SP 800-38F §6.4, which does not exist; they cite §5.1 with §6.2 or §6.3. The second KWP case is Algorithm 5 step 5, not step 6. CCM's tag-only ciphertext is the encrypted MAC, `T XOR MSB(S0)`, not `T`.

## Security Policy

The Security Policy is held outside this repository. Its edits are one pull request there for the family, and a second for the XTS statements if a release ships without XTS. Each merges together with the change it describes, and the criteria that read the policy run against that revision.

- **GCM IVs (IG C.H, SP 800-38D §9.1).** Every IV is a direct 96-bit draw, never an increment of an earlier one. No DRBG state is kept across a restart, so a loss of power does not replay a sequence of IVs. The chance that two random IVs are equal is bounded by the 2^32 limit on encryptions. The count of encryptions is lost with the process unless the operator carries it.
- **GMAC.** An empty plaintext is a supported GCM length. No separate GMAC claim is made.
- **ECB.** It leaves the approved services table. It is named as an algorithm tested through ACVP that no service of the signed library offers.
- **Operator rules,** one section: CBC IVs are unpredictable, with the two methods of SP 800-38A Appendix C; no CTR counter block repeats under a key, across messages, processes and restarts, or by wrapping; the same key bytes are never used for two modes, two CCM tag lengths or two CMAC lengths; a CCM nonce is never repeated; GCM and CCM counts are summed across instances, processes, forked children and restarts; the KEK is secret; failed GCM, CCM, CMAC, KW and KWP verifications are limited by the operator, since the module does not count them; at most 2^48 CMAC messages under a key.
- **XTS (SP 800-38E, IG C.I), when it ships.** The two rows of the approved services table, and the mode in the key and zeroization tables. The statement C.I prescribes, word for word, with its note on concatenated key components (SP 800-133r2 §6.3 method 1). A CKG entry for that method, put to the laboratory, since the operator does the concatenating. The module checks that the two halves differ and enforces the limit of 2^20 blocks. The two self-tests join the self-test list with their key size, directions and partial block, every total that counts them changes, and `ACVP-AES-XTS` joins the list of tested algorithms. Operator rules: storage devices only; one key scope for each key, across key objects, processes and restarts, with one data unit length; data unit numbers are consecutive from any first number and do not wrap; how data units map to the device is documented; at most 2^44 blocks for each key and 2^36 recommended, as the draft revision of SP 800-38E has it; XTS does not detect changed data.
- **CCM with an empty payload.** Accepted, with the two sentences of SP 800-38C that support it and the step that contradicts them. The statement that encryption of an empty payload gives `C = T` is corrected to the encrypted MAC.
- **CCM failures.** A malformed input and a wrong tag return one error after the same work.
- **Output and the error state (ISO/IEC 19790 §7.3.3).** Every function reads the state after its last computation. The two passages that say a running call may complete and return its output, in §2.3 and §4.6, are replaced for this family: a failure after that last read, or after the check before a C copy, is not seen, and the output may still be released. The lists of buffers zeroized on failure gain the encryption side of CBC, GCM and CCM.
- **Keys.** Each is set in place, and the statement that constructors leave an unwiped copy is replaced: no module function moves a key, and a Rust caller that moves one may leave a copy. Cipher state held in registers and scalar locals inside one block operation is disclosed as outside what the module can zeroize.
- **Handles.** The description of `OxiHandle` no longer covers AES handles, which have a mode header and need exclusive use to be freed.
- **Non-service functions.** The hidden `EcbKey` functions are described as they are. The five raw functions leave the production build. The statement that the per-block functions do not repeat the state check is corrected: they do.
- **Processor acceleration (IG 2.3.C).** `prd/module.md` lists the statements on the setting, the accelerators claimed, the implementations per algorithm, their self-tests and register contents, and quotes the known list. This family supplies the rows of the implementation table that "Accelerated implementations" names, AES-NI as the accelerator its block function uses, and carry-less multiplication as the instructions of its accelerated GHASH multiplication, which the known list does not name. The self-test list states that each implementation of the AES block function runs an AES-256-GCM known answer of its own, and gives the total of the AES group as the algorithm self-tests plus one per implementation.
- **Key transport (IG D.G).** The GCM and CCM rows cite SP 800-38F.
- **Names.** `kw_wrap_inverse` and its three siblings, and `ctr`, under their real names. KWP's integrity check is described as it is: four bytes, a length range and the padding.

## Compatibility

`OXI_ABI_VERSION` stays 4. No C symbol is removed or changed in signature.

For C callers:

- When XTS ships: four functions, one handle type and two services are added, which a program built against an earlier header does not see.
- A constructor given a NULL `key` with a `key_len` of 0 returns `10`, not `5`.
- A NULL required pointer given with a handle of another mode returns `10`, not `5`.
- `oxi_aes_gcm_seal` reports a DRBG that is in use or belongs to another process before a text or AAD over its limit.
- The order of checks changes. With the module not operational, a required pointer that is NULL now returns `10` and every other fault of step 1 returns `5`, a handle of another mode included, not `1`.
- A NULL optional pointer with a non-zero length returns `5`, not `10`.
- A constructor given a key the profile refuses together with a tag length, MAC length, count or limit that is not valid returns `6`.
- `oxi_aes_ccm_open` charges the key's count for a ciphertext too long for its nonce, and takes as long as for a wrong tag.
- KWP refuses plaintext over 2^32 − 8 bytes with `26`. An unwrap over the limit returns `26`, not `22`, when its length is a multiple of 8. A ciphertext of 2^32 + 8 bytes, which unwraps today, is refused.
- A constructor returns `1` if the module fails while it runs.

For Rust callers of the module crates:

- Keys are made with `new()` and `set_key`. The old constructors are gone.
- `ecb_encrypt`, `ecb_decrypt` and the five raw functions need the feature `testing-interfaces`.
- A failed encryption zeroizes its output. A call that finishes after the module has failed returns `NotOperational`.
- KWP has the new limit.

For callers of the `oxicrypt` crate:

- `aes_gcm_open_vec` returns `Plaintext`, not `Vec<u8>`.
- On a module that is not operational, a wrong buffer size returns `NotOperational`.

The removal of `accel-aes` ("Accelerated implementations") breaks a build that names it, as `prd/module.md` states. The crate-level functions of `oxicrypt-aes-accel` are replaced by the modules `aes_ni` and `pclmul`, whose serving functions return `false` until the module's self-test has passed in the process, and the crate depends on `oxicrypt-zeroize`. A caller who changes nothing runs the portable AES code, as a default build does today.

`CHANGELOG.md` states each of these.

## Rulings

**What the documents leave open**

- Key constructors: keys are set in place through `&mut self`, as the DRBGs are instantiated, and no function returns one by value.
- ECB: it leaves the approved services and the production build. The alternative was a C function for a mode the policy tells operators not to use for confidentiality.
- CCM with an empty payload: accepted. SP 800-38C says that the payload may be empty, and its own encryption gives a ciphertext of exactly the tag length, which step 1 of its decryption refuses. The question goes to the laboratory before submission (R1).
- XTS data unit length: fixed when the key is set, so the module enforces the single length SP 800-38E requires, as it does a CCM tag length.
- XTS data units: one for each call, in whole bytes. A caller with a run of sectors calls once for each, so a wrong length or number affects one sector. NIST's test files include lengths that are not whole bytes, which storage does not have.
- XTS data unit number: a number and not a byte string, up to the full 128 bits, so the byte order is the module's to get right.
- XTS-AES-256 under the CNSA profiles: admitted. CNSSP-15 names AES with 256-bit keys and no modes.
- Not offered: CCM tags and CMAC lengths under 64 bits, GCM tags under 128 bits, and CCM AAD over 2^64 − 2^16 − 1 bytes.
- Counts across processes and forked children: the operator's, as SP 800-38D §8.3 allows for local limits. An inherited key keeps working, unlike an inherited DRBG, because a child draws its IVs from a DRBG seeded with fresh entropy, so the chance of a repeat stays within the bound of SP 800-38D §8 while the summed count stays within 2^32.
- Failed verifications: counted by the operator. The standards recommend a limit and leave its value to the application.
- Accelerated AES: compiled into the module and selected by the acceleration setting, as `prd/module.md` rules.
- An authenticated mode per AES implementation: each block-function entry runs the AES-256-GCM vector on its implementation, by IG 10.3.A item 1.d, and keeps its one-block decryption for the inverse cipher.
- The multiplication in a block-function entry (rule 2): the portable one, so that each entry runs one implementation under test and a failure names it.
- The GHASH self-test vector (rule 2): the AES-256-GCM vector the group already uses, run with the multiplication under test and the portable block function, because no NIST-issued vector exists for a single GHASH multiplication.
- Names of the accelerated modules (rule 2): `aes_ni` and `pclmul`, with the list names `aes-ni` and `pclmul`.

**What is out of scope**

- Staging the output of `kw_unwrap`, `kw_unwrap_inverse`, `kwp_unwrap` and `kwp_unwrap_inverse` in Rust: they work in the caller's output buffer, which holds unverified data until the integrity check and is zeroized if it fails. The crate has no allocator, so it has nowhere else to put a key of any length, and the caller cannot read a buffer it has lent. The C functions stage the output.
- A module state check inside the serving functions of `oxicrypt-aes-accel`: `oxicrypt-aes`, their only caller, checks the state before every cipher block and before any output. Their working values in memory are zeroized by the rule of `prd/module.md`; processor registers are the limit stated there.
- Kani, fuzzing and Miri for `oxicrypt-aes-accel`: Kani and Miri do not model its processor instructions. Its tests compare it with the portable code, each of its implementations is self-tested at power-up, and the CI jobs that `prd/module.md` requires run each on a processor that has the instructions.
- A review of the other code of `oxicrypt-aes-accel`: this document adds its self-tests, its use of the setting, the module shape and the zeroization that the rules of `prd/module.md` require of every accelerated crate, and reviews none of its other code again.
- Requiring the operational state at `EcbKey::set_key`, at the crate-private `CmacKey` form and at the five functions that become testing interfaces (issue #315): they keep `require_self_test_started`, as `AGENTS.md` rules today, since the self-tests reach the cipher through them.
- Closing the window between the final state check and the release of the output: it needs output to be serialized against state changes across the whole library, and belongs to the module's own specification, as `prd/drbg.md` rules for `write_out`.

## Open risks

| # | Risk | Probe that settles it |
|---|---|---|
| R1 | The laboratory or CMVP does not accept a CCM decryption that returns an empty payload | the question, with both sentences and the step, put to the laboratory before submission; refusing empty payloads in both directions is one length check |
| R2 | A malformed CCM input can still be told from a wrong tag by timing | a `ccm_open_invalid` target in `tools/ct-validation`, run on a prototype before the rest of the build |
| R3 | The inverse cipher of each AES block implementation is self-tested as one raw block decryption, which the example of IG 10.3.A Resolution item 1.c accepts. A laboratory may read GeneralNote5 as asking for a known answer of a mode that uses the inverse cipher, on each implementation | the question put to the laboratory before submission. If it asks for one, each block-function entry also runs the KW inverse-cipher known answer on its implementation: `kw_wrap_inverse_core` and `kw_unwrap_inverse_core` (`crates/oxicrypt-aes/src/kw.rs`) are crate-private and generic over `BlockCipher`, as the GCM cores are, so the entry needs no new core and adds no entry to the list |

## Out of scope

- An AES without a secret-indexed table, whether bit-sliced or with a computed S-box. It removes the one access that depends on a secret, and needs its own specification and measurements.
- GCM IVs built by a protocol (IG C.H Scenario 1). No function claims it.
- Generating XTS keys, the key backup format of IEEE Std 1619-2007 clause 7, XTS on the accelerated path beyond the block function it already offers, and any on-disk format.
- SP 800-38E Revision 1. It is a draft that moves the reference to the 2025 edition of the IEEE standard. XTS is checked against it when it is final.
- The acceleration setting, the list of implementations, the validated configuration and the testing of both executions: `prd/module.md`.
- A new review of the code of `oxicrypt-aes-accel` beyond what the rules of `prd/module.md` change in it. A further accelerated implementation of either operation arrives by the steps of "Adding an implementation" there.
- The DRBGs that supply the GCM IV, and the shared range check, in `prd/drbg.md`.
