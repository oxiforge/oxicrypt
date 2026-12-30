# The module encrypts, authenticates and wraps keys with AES, and protects TLS records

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
- **TLS record.** One unit of the TLS record layer as it is sent: a five-byte header and a protected body. This document covers records protected with AES-GCM under TLS 1.2 (RFC 5246, RFC 5288) and TLS 1.3 (RFC 8446).
- **Record key.** An object that holds one AES-GCM key, the IV value its TLS version negotiates with the key, and a sequence number, for one direction of one connection. It seals records or opens them, never both.
- **Sequence number.** The 64-bit count of records sealed or opened under a record key. It starts at 0 and the module alone advances it. It is the counter part of every GCM IV the record key builds.
- **Seal and open.** To protect one record for sending, and to verify and decrypt one received record.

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
| The module draws the whole GCM IV | `NIST.FIPS-140-3-IG` C.H Scenario 2 | "The generation shall use an Approved DRBG that is internal to the module’s boundary" | `gcm_encrypt` takes a DRBG and no IV. No production function of the GCM encryption service encrypts under an IV the caller chose. |
| Every IV is a fresh draw | `NIST.FIPS-140-3-IG` C.H Scenario 2 | "However, this would be submitted under Scenario 4 given addition constraints" | That sentence covers IVs made by incrementing the last one. The GCM encryption service never does that, and the Security Policy says so. The record keys build their IVs under Scenario 1, in the rows below. |
| Encryptions per GCM key | `NIST.SP.800-38D` 8.3 | "The total number of invocations of the authenticated encryption function shall not exceed 232, including all IV lengths and all instances of the authenticated encryption function with the given key." | A key counts its encryptions and refuses at 2^32, which the text library prints flat. Counts across instances are the operator's. |
| Loss of power | `NIST.SP.800-38D` 9.1 | "A loss of power to the module shall not cause the repetition of IVs." | No DRBG state is kept across a restart, so the next IV of the GCM encryption service comes from fresh entropy. The Security Policy states it. A record key does not outlive the process, in the rows below. |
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
| A GCM IV built by TLS | `NIST.FIPS-140-3-IG` C.H Scenario 1 | "If an IV is constructed according to the TLS/DTLS 1.2 or TLS/DTLS 1.3 protocol, then this IV may only be used in the context of the AES-GCM mode encryption within the same version of the TLS/DTLS protocol." | A record key is of one TLS version and builds IVs only inside its own seal and open functions. No function returns an IV for use elsewhere, and no function encrypts under an IV the caller supplies whole for each record. |
| Who manages the counter | `NIST.FIPS-140-3-IG` C.H Scenario 1 | "the counter portion of the IV shall be managed by the module within its cryptographic boundary" | The sequence number is held in the record key, starts at 0, and is advanced only by a seal or a successful open. No function sets it. |
| Where the key and IV values come from | `NIST.FIPS-140-3-IG` C.H Scenario 1, path ii | "This application negotiates the protocol session’s keys and the client_write_iv and server_write_iv values." | The setters take the key and the IV value as bytes from the application that ran the handshake. The module's TLS key derivation (`prd/tls-kdf.md`) is one way to produce them and is not required. Compliance is shown by path ii (Open risk R4). |
| The key may be entered | `NIST.FIPS-140-3-IG` C.H Resolution | "An AES-GCM key may either be generated internally or entered into the cryptographic module." | As above. |
| TLS 1.3 nonce | `RFC.8446` 5.3 | "The padded sequence number is XORed with either the static client_write_iv or server_write_iv (depending on the role)." | The IV of each TLS 1.3 record is the 12-byte IV value with the sequence number, as 8 big-endian bytes, XORed into its last 8 bytes. |
| TLS 1.3 first record | `RFC.8446` 5.3 | "the first record transmitted under a particular traffic key MUST use sequence number 0" | A record key starts at 0, and a key update is a new record key. |
| TLS 1.3 additional data | `RFC.8446` 5.2 | "the additional data input is the record header" | Seal writes the five header bytes and authenticates them. Open authenticates the five bytes it received. |
| TLS 1.3 record size | `RFC.8446` 5.4 | "the full encoded TLSInnerPlaintext MUST NOT exceed 2^14 + 1 octets" | Content and padding together are at most 2^14 bytes. Open refuses a longer record before it decrypts. |
| TLS 1.3 padding | `RFC.8446` 5.4 | "If a receiving implementation does not find a non-zero octet in the cleartext, it MUST terminate the connection with an "unexpected_message" alert." | Open strips the zero bytes and returns the content type. A record that decrypts to zeros alone closes the key, with a result of its own, so that the caller sends this alert and not the one of the next row. Seal refuses content type 0, which no receiver can read back. |
| A record that does not verify | `RFC.8446` 5.2 | "If the decryption fails, the receiver MUST terminate the connection with a "bad_record_mac" alert." | A failed open closes the key, with the one exception of the next two rows. The caller sends the alert on the failure itself. |
| Records a TLS 1.3 server skips | `RFC.8446` 4.2.10 | "discarding records which fail deprotection (up to the configured max_early_data_size)" | A server that rejects early data tries records that fail. `set_open_key_skipping` takes a number of bytes, and the key tolerates records whose tag fails until their bodies add up to more than it. |
| When the skipping ends | `RFC.8446` 4.2.10 | "Once a record is deprotected successfully, it is treated as the start of the client's second flight" | The first record that opens ends the tolerance for the rest of the key's life. |
| The sequence number does not wrap | `NIST.FIPS-140-3-IG` C.H Scenario 1 | "the module shall ensure that when the sequence number would wrap, either party (the client or the server) that encounters this condition, rekeys (e.g., see Section 4.6.3 in RFC 8446) or terminates the connection" | A record key refuses long before the wrap: a seal key at the limit of the row below, an open key at 2^64 − 1 records. The caller rekeys by setting a new record key. The Security Policy states it. |
| Records sealed under one key | `RFC.9325` 4.4 | "it is RECOMMENDED that the same limit of 2^24.5 records is used for both versions" | A seal key of either version seals 23,726,566 records, the whole number below 2^24.5, and then returns `KeyExhausted`. |
| Why 2^24.5 | `RFC.8446` 5.5 | "For AES-GCM, up to 2^24.5 full-size records (about 24 million) may be encrypted on a given connection while keeping a safety margin of approximately 2^-57 for Authenticated Encryption (AE) security." | As above. |
| TLS 1.2 nonce | `RFC.5288` 3 | "The salt length (SecurityParameters.fixed_iv_length) is 4 octets." | The IV of each TLS 1.2 record is the 4-byte salt followed by 8 explicit bytes, which are sent in the record. |
| TLS 1.2 explicit nonce | `RFC.9325` 7.2.1 | "It is therefore RECOMMENDED that TLS 1.2 implementations use the 64-bit sequence number to populate the nonce_explicit part of the GCM nonce" | Seal writes the sequence number as the 8 explicit bytes. The caller cannot choose them. Open takes them from the record. |
| TLS 1.2 exhaustion | `NIST.FIPS-140-3-IG` C.H Scenario 1 | "triggers a handshake to establish a new encryption key" | The seal limit above is reached first, and the caller's new handshake gives a new record key. The Security Policy states it. |
| TLS 1.2 additional data | `RFC.5246` 6.2.3.3 | "additional_data = seq_num + TLSCompressed.type + TLSCompressed.version + TLSCompressed.length" | The module builds these 13 bytes from its own sequence number, the record's type and version, and the content length. |
| TLS 1.2 record size | `RFC.5246` 6.2.1 | "The length MUST NOT exceed 2^14." | Content is at most 2^14 bytes. Compression is not offered. |
| TLS 1.2 sequence number | `RFC.5246` 6.1 | "Sequence numbers are of type uint64 and may not exceed 2^64-1." | An open key refuses at 2^64 − 1 records. |
| After a loss of power | `NIST.FIPS-140-3-IG` C.H Scenario 3a | "In case the module’s power is lost and then restored, a new key for use with the AES-GCM encryption/decryption shall be established." | A record key exists only in the memory of one process. No function saves or restores one, so a restart cannot continue a sequence. The Security Policy states the condition in its guidance to the operator, §11.3. |
| What the Security Policy says of TLS | `NIST.FIPS-140-3-IG` C.H Scenario 1 | "the module’s Security Policy and the Validation Test Report shall explicitly state the module’s compatibility with TLS/DTLS 1.2 or TLS/DTLS 1.3 as appropriate, and the module’s support for acceptable AES-GCM cipher suites from Section 3.3.1 of SP 800-52 rev1 or SP 800-52rev2" | The Security Policy statements below. |
| The rest of TLS is not validated | `NIST.FIPS-140-3-IG` D.C Resolution 2 | "then the Security Policy shall state that no parts of this protocol, other than the approved cryptographic algorithms and the KDFs, have been tested by the CAVP and CMVP" | The Security Policy statements below. |
| The IV value is sensitive | `NIST.FIPS-140-3-IG` C.H Additional Comment 10 | "the AES GCM IV shall be considered an SSP (PSP or CSP) within the module validation" | The IV value of a record key is zeroized with the key, and is in the Security Policy's SSP table. |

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
9. **A TLS implementation** gives the module a traffic key and its IV value once, and then one record at a time. It receives each record ready to send, or the content of each record received. It never builds a GCM IV or a record header's authenticated data, and it cannot repeat or choose a sequence number.
10. **A TLS implementation that keeps a traffic key too long** gets `KeyExhausted` at 23,726,566 records sealed, and can read at any time how many records are left, so that it rekeys before the refusal.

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

### TLS record keys

```rust
// oxicrypt-aes
pub struct Tls13RecordKey { /* private */ }
pub struct Tls12RecordKey { /* private */ }

impl Tls13RecordKey {
    pub const fn new() -> Self;
    pub fn set_seal_key(&mut self, key: &[u8], iv: &[u8; 12]) -> Result<(), Error>;
    pub fn set_open_key(&mut self, key: &[u8], iv: &[u8; 12]) -> Result<(), Error>;
    pub fn set_open_key_skipping(&mut self, key: &[u8], iv: &[u8; 12], skip_bytes: u64) -> Result<(), Error>;
    pub fn seal(&mut self, content_type: u8, content: &[u8], padding: usize, record_out: &mut [u8]) -> Result<usize, ModeError>;
    pub fn open(&mut self, record: &[u8], content_out: &mut [u8]) -> Result<(u8, usize), ModeError>;
    pub fn records_left(&self) -> u64;
}

impl Tls12RecordKey {
    pub const fn new() -> Self;
    pub fn set_seal_key(&mut self, key: &[u8], salt: &[u8; 4]) -> Result<(), Error>;
    pub fn set_open_key(&mut self, key: &[u8], salt: &[u8; 4]) -> Result<(), Error>;
    pub fn seal(&mut self, content_type: u8, content: &[u8], record_out: &mut [u8]) -> Result<usize, ModeError>;
    pub fn open(&mut self, record: &[u8], content_out: &mut [u8]) -> Result<(u8, usize), ModeError>;
    pub fn records_left(&self) -> u64;
}
```

- **What a record key is.** One AES-GCM key of 16 or 32 bytes, the IV value of its TLS version, a sequence number, a direction, and the identity of the process that set it. Neither type is `Clone`, and both follow every rule of "Keys" above: `new()` holds no key and needs no module state, a setter keys the object where it lies, a refused setter changes nothing, and dropping the object zeroizes the schedule and the IV value. Every function that uses the key takes `&mut self`, so the borrow checker gives each call exclusive use.
- **Services.** Four values join `Service` in `oxicrypt-module`: `Aes128GcmTls13 = 78`, `Aes128GcmTls12 = 79`, `Aes256GcmTls13 = 88` and `Aes256GcmTls12 = 89`. Each is admitted by exactly the profiles that admit the GCM service of its key size. The key length selects the service; a 24-byte key is `InvalidInput`. Their printed names are `AES-128-GCM under TLS 1.3`, `AES-128-GCM under TLS 1.2`, `AES-256-GCM under TLS 1.3` and `AES-256-GCM under TLS 1.2`.
- **Setting a key, in order:** module operational, `NotOperational`; key length, `InvalidInput`; the profile admits the service, `AlgorithmRestricted`. Then the old schedule and IV value are zeroized, the new schedule is derived in place, the IV value is copied, the sequence number is set to 0, the direction and the process are recorded, and the module state is read again as "Keys" rules. No function sets or restores a sequence number, and no function reads the key or the IV value back.
- **TLS 1.3 seal.** `content_type` is 1 to 255. `content` and `padding` together are at most 2^14 bytes. The record is `5 + content + 1 + padding + 16` bytes, and `record_out` is at least that long. The module writes the header `23, 3, 3` and the two-byte length of what follows it; encrypts the content, the content type and `padding` zero bytes under the IV of the Standards row "TLS 1.3 nonce", with the five header bytes as additional data; writes the ciphertext and the 16-byte tag; and returns the record's length. Bytes of `record_out` past the record are not written.
- **TLS 1.3 open.** `record` is one whole record: its length field equals the length of what follows the header, which is 17 to 2^14 + 17 bytes. `content_out` is at least that length less 16. The module verifies the tag over the five header bytes as received, decrypts, and finds the last byte that is not zero in one pass over the whole decrypted body, with no branch on a byte, so that the time of an open does not tell how much of a record is padding. It returns that byte as the content type and the count of bytes before it as the content length, and zeroizes the bytes of `content_out` from the content type on. A record with no such byte closes the key. The header's type and version bytes are authenticated and not otherwise read.
- **TLS 1.2 seal.** `content` is at most 2^14 bytes. The record is `5 + 8 + content + 16` bytes. The module writes the header `content_type, 3, 3` and the length; the sequence number as the 8 explicit bytes; and the ciphertext and tag, made under the IV of the Standards row "TLS 1.2 nonce" with the 13 bytes of the row "TLS 1.2 additional data".
- **TLS 1.2 open.** `record` is one whole record whose length field equals the length of what follows the header, 24 to 2^14 + 24 bytes. `content_out` is at least that length less 24. The header's type and version bytes go into the additional data as received and are not otherwise read. The IV is the salt and the 8 explicit bytes as received. The additional data holds the key's own sequence number, never the explicit bytes, so a record that is replayed, dropped or reordered fails. It returns the header's content type and the content length.
- **Every seal and open, in order:** module operational; the key is set, for this direction, by this process, or `InvalidInput` for each; the profile admits the service; the key is not closed and not at its limit, or `KeyExhausted`, before any byte of a record is read; the content type, the lengths and the buffer, `InvalidInput`, `InvalidPayloadLength` for content, padding or a record over its limit, and `LengthMismatch` for a record whose length field disagrees with its length or is under the minimum and for an output buffer that is too short; the operation, through the GCM cores `gcm_encrypt` and `gcm_decrypt` use; the final state check; return.
- **The sequence number.** A seal takes the current number and advances it before it encrypts. The peer counts the records it receives, so a number that is taken and not sent would make every later record fail at the peer: a seal that fails after its number is taken closes the key, and the application ends the connection. Nothing that can fail for a reason of the caller's happens after the number is taken, and the C function allocates before it. An open advances the number only when the record verifies and is well formed. A seal key refuses with `KeyExhausted` once 23,726,566 records are sealed, and an open key once 2^64 − 1 records are opened; the key stays exhausted. A closed key returns `KeyExhausted` for every later call. `records_left` gives the records a seal key can still seal, or an open key can still open, and 0 for an empty or closed key. It is status output and has no gate, as `invocations` is.
- **Failed opens.** A failed open is a tag that does not verify, which returns `TagMismatch`, or a TLS 1.3 record that verifies and holds no content type, which returns `InvalidInput`. A failed open closes the key: every later open returns `KeyExhausted` and reads no record. The caller sends its alert on the failure itself, `bad_record_mac` for the first and `unexpected_message` for the second. A refusal made before the cipher runs is no failed open and leaves the key as it was.
- **Skipping rejected early data.** `set_open_key_skipping` sets a TLS 1.3 open key that tolerates records whose tag does not verify, for a server that rejects early data (RFC 8446 §4.2.10). Each such record returns `TagMismatch`, leaves the sequence number at 0, and adds the length of its body, the bytes after the header, to a count. The key closes when the count passes `skip_bytes`, which the caller derives from its `max_early_data_size`. The first record that opens ends the tolerance for good, and from then on the key is as one set by `set_open_key`. A record that verifies and holds no content type closes the key whatever the count. `Tls12RecordKey` has no such setter: TLS 1.2 has no case in which a receiver continues after a record fails.
- **What the TLS implementation keeps.** The module checks what this section states and no more. The caller decides which content types its connection state allows, refuses empty handshake and alert records, parses alerts, sends every alert, and gives each setter of a seal key key material that no setter of a seal key has had before. Under TLS 1.3 it also refuses a protected `change_cipher_spec` and drops the unprotected compatibility `change_cipher_spec` before it calls `open`. The rustdoc of both types and the header say so.
- **Failure.** Any error after the first byte is written zeroizes `record_out` or `content_out` over the length the call would have written. An open that does not verify writes no plaintext. The final state check is made before a mismatch is returned as well as before a success.
- **Another process.** A record key used in a process other than the one that set it returns `InvalidInput`, in both directions, and is not changed. A forked child would otherwise seal under the sequence numbers its parent uses. `oxicrypt-aes` reads the process identity from `oxicrypt_platform::process_id`, as a DRBG does, and depends on `oxicrypt-platform` for it.
- **Self-tests.** Four known-answer tests join the AES group: a seal and an open for each TLS version, each of one record. A self-test cannot call `seal` or `open`, whose gate and final state check admit only an operational module. So each of the four operations has a crate-private core that builds the IV and the additional data, calls the GCM core, and for a TLS 1.3 open scans the padding; the public function adds the gate, the checks on the key, the sequence number and the final state check around that core, and the self-test runs the core with `require_self_test_started`, as the mode self-tests run the cores of their modes. The TLS 1.3 vector is a record of the trace in RFC 8448 section 3, under AES-128-GCM. The TLS 1.2 vector is under AES-256-GCM and comes from an independent generator, by the source rule of `prd/hash-and-hmac.md`, anchored on a NIST-issued GCM case. With them the group holds 37 algorithm self-tests, `ALGORITHM_SELF_TESTS` is 37, and the 33 of "XTS" counts the group without them.
- **Test-only entry point.** `preset_sequence` on both record keys sets the sequence number and compiles only under `fault-injection`, so that a test reaches the seal limit and the wrap without sealing millions of records. A default build and the validated build do not have it.
- **Algorithm testing.** The record functions run the GCM code that `ACVP-AES-GCM` tests, and no capability is added (Open risk R5).
- **Timing.** A tag is compared by `oxicrypt_module::ct_eq`, whose evidence is that of `prd/module.md`. A wrong tag and a record with no content type return different results and take different times, since the first is refused before decryption; only the holder of the key can make the second, so nothing is hidden by making them alike. `tools/ct-validation` has the target `tls13_open_padding`, which times the open of two records of one length, one with no padding and one that is padding but for its content type, each on a fresh key, and the control `tls13_open_padding_leaky` under `fixture`, which scans back from the end and must be reported as a leak.

### One comparison for the family

Every comparison of a computed authentication value with a received one, and of two key halves, is made by `oxicrypt_module::ct_eq` (`prd/module.md`): the GCM tag in `gcm_decrypt` and in both record opens, the CCM tag, the KW integrity value, the CMAC in `cmac_verify`, and the two halves of an XTS key. No other function of `oxicrypt-aes` or `oxicrypt-cmac` compares two byte strings. CCM keeps its rule that a malformed input and a wrong tag are not told apart: the result of `ct_eq` and the malformed flag are combined without a branch. KWP's integrity check stays in `kwp_icv_fault`, which tests a prefix, a length range and padding in one pass and is not an equality of two strings; `byte_comparisons_are_listed` names it with that reason. The timing targets `cmac_verify` and `ccm_open_invalid` of `tools/ct-validation`, and their controls, measure the functions as they call `ct_eq`.

**Every bit of a tag is compared.** A test for each of `gcm_decrypt`, `ccm_decrypt` at every tag length a CCM key can be set for (8, 10, 12, 14 and 16 bytes), and the open of each record key set by `set_open_key` first opens the unchanged input to its plaintext, then flips each single bit of the tag in turn and expects `TagMismatch` every time, with the output left as the test filled it. The plaintext is not empty and differs from the fill in every byte. Each record-key case, the unchanged one included, runs on a key of its own, since a failed open closes the key and a good one advances its sequence number. The GCM and CCM tests are in place before those comparisons move to `ct_eq`, and pass unchanged after; the record opens compare with `ct_eq` from the start.

### Error texts

The `Display` text of a `ModeError` variant is one clause for each cause the variant is returned for, a cause being one item of the lists below, and each clause holds the cause and the action that fixes it. The rustdoc of the variant lists the same causes. The `oxicrypt` crate's `Error` variant with the same code does the same for the causes that crate returns it for. Two variants have more than one kind of cause.

`ModeError::InvalidPayloadLength`:

- an input longer than the mode permits: a CCM encryption for its nonce length, GCM, KW and KWP, a KWP wrapped length the platform cannot hold among them;
- an empty ECB or CBC input, which must hold at least one block;
- for a TLS record key, content, padding or a record over its limit.

`ModeError::LengthMismatch`:

- an output buffer of the wrong size for CTR, GCM, CCM, KW, XTS and a KWP unwrap, a MAC output buffer of the wrong size for `cmac`, and an output buffer that is too short for a KWP wrap and for a record key;
- a KW input below the mode's minimum or not a multiple of 8 bytes, a KWP ciphertext under 16 bytes or not a multiple of 8, and an empty KWP plaintext;
- an XTS input that is not as long as the key's data unit;
- a TLS record whose length field disagrees with the record or is under the minimum.

The `oxicrypt` crate, code 26: an AES input longer than the mode permits, for GCM, a CCM encryption, KW and KWP; an empty CBC input; and the record-key cause above. Code 23: an output slice that is not the length the operation writes, for GCM, CCM, CBC, CTR, XTS, KW and the CMAC output; the KW and KWP input causes and the XTS cause above; and a TLS record whose length field disagrees with the record or is under the minimum. An output too short for a KWP call or for a record is `BufferTooSmall = 11` there, and is not a cause of code 23.

In both crates a TLS record shorter than its 5-byte header, which has no whole length field, is `LengthMismatch` too, and the clause about a record's length field names it.

`KeyExhausted`, code 34, has two causes: the key cannot serve the call within its invocation limit, or it is a TLS record key that an earlier failure closed. Its text in `oxicrypt-module` and in the `oxicrypt` crate names both causes and the one action, to establish a new key, and the rustdoc of both variants lists them.

A test in `oxicrypt-aes` and one in the `oxicrypt` crate hold a table with a row for each cause: a phrase for the cause and a phrase for its action. The text holds as many clauses as the table has rows. `cmac` returns the `ModeError` of `oxicrypt-aes`, so a test in `oxicrypt-cmac` calls it with a wrong output length and checks the clause of that cause, not the count. For each row the test finds the clause that holds the cause's phrase and requires the action's phrase in that clause and no other row's action there. For each cause a unit test can produce with a call, it makes the call and reads the text from the error returned. The others are checked against the text alone: a GCM text over its limit, the upper limits of KW and KWP, and a length the platform cannot hold.

### Tests of refusals and of long messages

**A profile refusal names its service.** For every service of this family and every profile that does not admit it, the four record-key services among them, a unit test calls, under the profile, each function of `oxicrypt-aes` and `oxicrypt-cmac` that checks that service, key setters and operations alike, and compares the `service` field of `Error::AlgorithmRestricted { service }` with it. They are unit tests because an operation is reached under such a profile only on a key set by the crate's own setter that skips the profile check. Each crate's test holds a table of its checking functions with the service of each, and `doc-guard` holds the table to the functions of the crate that make the check, so one added later is covered. Which services a profile refuses is the module's table, tested in `oxicrypt-module`; this test reads it through `require_allowed`. No test of the two crates matches the variant without comparing the field.

**Long GCM messages.** `scripts/gen-tls12-record-vectors.py` also writes, for each of the three key sizes, one AES-GCM known answer over a message of at least 257 blocks with associated data, and for each of the two TLS 1.2 record services a record whose content is 2^14 bytes. `gcm_encrypt` and `gcm_decrypt` are tested against the first, and the seal and open of a TLS 1.2 record key against the second. A message of that length carries the block counter out of its low byte, as no other known answer in the repository does. The generator is independent of the module: it holds its own AES and GHASH, and imports nothing but `argparse`, `json`, `struct` and `sys` of the Python standard library.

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

The 38 existing `oxi_aes_*` functions keep their names and signatures: ten constructors, seven free functions, two count queries and nineteen operations. Any number of threads may use one key handle at once, except `_key_free`, which needs exclusive use. Freeing a handle of another mode frees nothing.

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

**TLS record keys in C.** Twelve functions and two handle types, `OxiAesTls13Key` and `OxiAesTls12Key`, in `crates/oxicrypt-ffi/src/aes.rs`:

```c
int oxi_aes_tls13_seal_key_new(const uint8_t *key, uintptr_t key_len, const uint8_t *iv /* 12 */, OxiAesTls13Key **out);
int oxi_aes_tls13_open_key_new(const uint8_t *key, uintptr_t key_len, const uint8_t *iv /* 12 */, uint64_t skip_bytes, OxiAesTls13Key **out);
int oxi_aes_tls13_seal(OxiAesTls13Key *k, uint8_t content_type, const uint8_t *content, uintptr_t content_len, uintptr_t padding_len, uint8_t *record_out, uintptr_t record_cap, uintptr_t *written);
int oxi_aes_tls13_open(OxiAesTls13Key *k, const uint8_t *record, uintptr_t record_len, uint8_t *content_out, uintptr_t content_cap, uint8_t *content_type_out, uintptr_t *written);
int oxi_aes_tls13_key_records_left(OxiAesTls13Key *k, uint64_t *out);
void oxi_aes_tls13_key_free(OxiAesTls13Key *k);

int oxi_aes_tls12_seal_key_new(const uint8_t *key, uintptr_t key_len, const uint8_t *salt /* 4 */, OxiAesTls12Key **out);
int oxi_aes_tls12_open_key_new(const uint8_t *key, uintptr_t key_len, const uint8_t *salt /* 4 */, OxiAesTls12Key **out);
int oxi_aes_tls12_seal(OxiAesTls12Key *k, uint8_t content_type, const uint8_t *content, uintptr_t content_len, uint8_t *record_out, uintptr_t record_cap, uintptr_t *written);
int oxi_aes_tls12_open(OxiAesTls12Key *k, const uint8_t *record, uintptr_t record_len, uint8_t *content_out, uintptr_t content_cap, uint8_t *content_type_out, uintptr_t *written);
int oxi_aes_tls12_key_records_left(OxiAesTls12Key *k, uint64_t *out);
void oxi_aes_tls12_key_free(OxiAesTls12Key *k);
```

They follow the six steps above, with these particulars.

- **One call at a time.** A record handle serves one call at a time, since each call changes its sequence number. A second call while one runs returns `Busy = 32` and changes nothing, by the hold word that the hash handles of `prd/hash-and-hmac.md` use. `_key_free` needs exclusive use, as every free function does.
- **Step 1.** The required pointers are the handle, `key`, `iv` or `salt`, `record`, `record_out`, `content_out`, `content_type_out`, `written` and `out`. `content` is optional. `content_len`, `padding_len`, `record_len`, `record_cap` and `content_cap` are held to `isize::MAX`, and an output that shares a byte with an input or with the handle is `InvalidInput = 5`.
- **After step 3,** on a seal, an open or a count query: the handle belongs to this process, `InvalidInput = 5`; it is not in use, `Busy = 32`; on a seal or an open it is of the direction called, `InvalidInput = 5`; on a seal or an open it is not closed and not at its limit, `KeyExhausted = 34`, before any byte of a record is read.
- **Step 5.** Content type 0 on a TLS 1.3 seal is `InvalidInput = 5`. Content, padding or a record over its limit is `InvalidPayloadLength = 26`. A record whose length field disagrees with `record_len`, or is under the minimum, is `LengthMismatch = 23`. A `record_cap` or `content_cap` under what the call needs is `BufferTooSmall = 11`, and on an open the need is the length of the decrypted body, which a TLS 1.3 caller knows from `record_len` before the padding is known.
- **Step 6.** `Internal = 255` when the staging memory cannot be had, which a seal asks for before it takes its sequence number; `TagMismatch = 22`; `InvalidInput = 5` for a TLS 1.3 record that verifies and holds no content type.
- **Output.** A seal stages the record and an open the content, and each copies to the caller only after the state is read again, as every operation of this interface does. A call that fails before its first copy leaves every output untouched. An open makes three copies, the content, the content type and the length; if the state check before a later one refuses, the earlier ones are zeroized, as "The C interface" rules, and the call returns `1`.
- **Fuzzing, the header and the ABI.** The twelve functions join the fuzz target of this family and the header, and they join the tables of the `c-integration` cases. The ten that return a code join `test_buffer_contract` and `test_aes_order_of_checks`, whose tables the Makefile holds to every `int oxi_aes_*` function of the header. The eight that take an existing handle join `test_key_handle_kind_checked`, and the Makefile's pattern for that table is widened to the two record handle types. The header states, for each of the ten, every code it can return, in the order above. Each count that "Documents and checks that count the functions" gives for the AES functions rises by what the twelve add, in the change that adds them. Twelve lines are appended to `crates/oxicrypt-ffi/abi/v4.txt`. `OXI_ABI_VERSION` stays 4, and no status code is added.

### The `oxicrypt` crate

The record keys have the types `AesTls13Key` and `AesTls12Key`, and `Module` has one method for each of the ten C functions that is not a free function: `aes_tls13_seal_key`, `aes_tls13_open_key`, `aes_tls13_seal`, `aes_tls13_open`, `aes_tls13_records_left`, and the same five with `tls12`. A seal and an open take the key by `&mut`. An open returns the content type and the content length. Dropping a key calls its free function.

Every other C function has its method already. Three things change.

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
| Record key empty | a seal, an open | `InvalidInput`; output untouched |
| Record key empty or set | a setter succeeds | key set for that direction, sequence number 0, skipping as given |
| Record key being set | the module fails while the schedule is derived | key empty; `NotOperational` |
| Record key set to seal | `open`, or set to open and `seal` | `InvalidInput`; the key is unchanged |
| Seal key below its limit | `seal` | the sequence number is taken and advanced, then the record is sealed |
| Seal key at 23,726,566 records | `seal` | `KeyExhausted`; nothing written; it stays exhausted |
| Open key | a record that verifies and is well formed | content returned; the sequence number advances |
| Open key | a failed open | `TagMismatch` or `InvalidInput`; the key is closed |
| Open key set to skip, no record opened yet | a tag that does not verify, within `skip_bytes` | `TagMismatch`; the body's length counted; the sequence number stays at 0 |
| Open key set to skip, no record opened yet | a tag that does not verify, past `skip_bytes` | `TagMismatch`; the key is closed |
| Open key set to skip | the first record that opens | content returned; the skipping is over for good |
| Seal key | a seal fails after its number is taken | the error; the key is closed |
| Open key closed, or at 2^64 − 1 records | `open` | `KeyExhausted`; the record is not read |
| Process forked | child uses an inherited record key | `InvalidInput`; the key is unchanged in both processes |
| Record handle in use | a second call in C | `Busy = 32`; nothing changes |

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
| A TLS record's tag does not verify | output untouched | `TagMismatch` / `22`; the key is closed unless it is skipping |
| A TLS 1.3 record verifies and holds no content type | output zeroized in Rust, untouched in C | `InvalidInput` / `5`; the key is closed |
| A TLS record's length field is wrong, or the record is over its limit | output untouched; the key unchanged | `LengthMismatch` / `23`; `InvalidPayloadLength` / `26` |
| A seal fails after its sequence number is taken | output zeroized in Rust, untouched in C | the error; the key is closed |
| A record key is closed or at its limit | output untouched; no record byte read | `KeyExhausted` / `34` |
| A record key is used by another process | output untouched; the key unchanged | `InvalidInput` / `5` |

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
| Records sealed per record key | 23,726,566 | the whole number below 2^24.5 = 2^24 × √2 = 23,726,566.4; RFC 8446 §5.5, RFC 9325 §4.4 | one direction of one connection, between key changes |
| Records opened per record key | 2^64 − 1 | the sequence number does not wrap; RFC 8446 §5.3, RFC 5246 §6.1 | one direction of one connection |
| Record key IV value | 12 bytes for TLS 1.3, 4 bytes for TLS 1.2 | RFC 8446 §5.3; RFC 5288 §3 | one key |
| TLS record content | 0 to 2^14 bytes, with the TLS 1.3 padding counted in | RFC 8446 §5.4; RFC 5246 §6.2.1 | one record |
| TLS record, longest | 16,406 bytes for TLS 1.3, 16,413 for TLS 1.2 | 5 + 2^14 + 1 + 16; 5 + 8 + 2^14 + 16 | one seal or open |
| TLS record, shortest | 22 bytes for TLS 1.3, 29 for TLS 1.2 | 5 + 1 + 16; 5 + 8 + 16 | one open |
| Failed opens a key tolerates | 0; for a TLS 1.3 key set to skip, record bodies up to `skip_bytes` in total before its first record opens | RFC 8446 §5.2; §4.2.10 | one key |
| Record-key services | 4 | two key sizes, two TLS versions | the profile tables |
| Record-key self-tests | 4 | a seal and an open for each TLS version | power-up |
| Record-key C functions | 12 | six for each TLS version | header, `abi/v4.txt`, fuzz coverage |
| Throughput budget | within 3 percent of the parent commit | chosen, to catch an unintended cost; the change adds one atomic read to each call | GCM encryption of 64 bytes and of 16 KiB |

## Platform behaviour relied on

| Behaviour | Confirmed by |
|---|---|
| A 64-bit atomic compare-and-swap exists on every target | the `i686` job of CI, which builds `oxicrypt-aes` for a 32-bit target and runs its KWP length tests there |
| `black_box` keeps the masks of GHASH, MixColumns and the CMAC doubling from being compiled back into branches | `tools/ct-validation`, targets `ghash`, `aes_gmul` and `cmac_subkey`, on the machine that runs it; not guaranteed by the compiler |
| A malformed CCM input cannot be told from a wrong tag by timing | `tools/ct-validation`, target `ccm_open_invalid`, on the tested machine: CLEAN at the default sample count, worst absolute t 2.741. Its control `ccm_open_invalid_leaky`, which refuses a malformed input early, reports LEAK |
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
| `runs` (the `seam` module of `oxicrypt-aes`), the count of runs of one implementation on the calling thread, and `served` in `aes_ni` and in `pclmul`, the count of calls an implementation served outside its self-test, compiled only under `cfg(test)` or `fault-injection` | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | Y | n/a | n/a | test-only |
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
| New: `new` (`Tls13RecordKey`, `Tls12RecordKey`) | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | Y | n/a | n/a | consistent |
| New: `set_seal_key`, `set_open_key` (both record keys), `set_open_key_skipping` (`Tls13RecordKey`) | n/a | n/a | n/a | Y | Y | n/a | Y | Y | Y | Y | Y | n/a | consistent |
| New: `seal` (both record keys) | n/a | n/a | n/a | Y | Y | n/a | Y | Y | Y | Y | Y | n/a | consistent |
| New: `open` (both record keys) | n/a | n/a | n/a | Y | Y | Y | Y | Y | Y | Y | Y | n/a | consistent |
| New: `records_left` (both record keys) | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | Y | n/a | n/a | consistent |
| New: `preset_sequence` (both record keys) | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | Y | n/a | n/a | test-only |
| New: `tls13_key_is_zero`, `tls12_key_is_zero` | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | Y | n/a | n/a | test-only |
| New: `oxi_aes_tls13_seal_key_new`, `oxi_aes_tls13_open_key_new`, `oxi_aes_tls12_seal_key_new`, `oxi_aes_tls12_open_key_new` | Y | Y | Y | Y | Y | n/a | Y | Y | Y | Y | Y | Y | consistent |
| New: `oxi_aes_tls13_seal`, `oxi_aes_tls12_seal` | Y | Y | Y | Y | Y | n/a | Y | Y | Y | Y | Y | Y | consistent |
| New: `oxi_aes_tls13_open`, `oxi_aes_tls12_open` | Y | Y | Y | Y | Y | Y | Y | Y | Y | Y | Y | Y | consistent |
| New: `oxi_aes_tls13_key_records_left`, `oxi_aes_tls12_key_records_left` | Y | Y | Y | n/a | n/a | n/a | Y | Y | n/a | Y | Y | Y | consistent |
| New: `oxi_aes_tls13_key_free`, `oxi_aes_tls12_key_free` | Y | n/a | n/a | n/a | n/a | n/a | n/a | n/a | Y | Y | n/a | Y | consistent |
| New: `aes_tls13_seal_key`, `aes_tls13_open_key`, `aes_tls13_seal`, `aes_tls13_open`, `aes_tls13_records_left`, `aes_tls12_seal_key`, `aes_tls12_open_key`, `aes_tls12_seal`, `aes_tls12_open`, `aes_tls12_records_left` | n/a | n/a | n/a | Y | Y | Y | Y | Y | Y | Y | Y | n/a | consistent |

## Memory safety and verification

| Check | Target | What it shows | Disposition |
|---|---|---|---|
| `SAFETY` comments | `aes.rs` and `oxicrypt-aes-accel` | every `unsafe` block states why its contract holds; `clippy::undocumented_unsafe_blocks` reports none in these files | in scope |
| Kani | the single length-limit functions; the KWP integrity check; the GCM and CTR counter increments; the CMAC doubling; CCM's first block and counter blocks; `write_all`; `span` | `span` returns `NullPointer` for a required NULL pointer, `InvalidInput` for an optional NULL pointer with a length, for a length above `isize::MAX` and for a range that passes the end of the address space, and accepts every other range unchanged; each limit function accepts exactly the lengths this document states, for every `usize`, and every accepted length is one the standard allows; the integrity check finds no fault exactly when SP 800-38F Algorithm 6 would accept, for padded plaintext of 8, 16 and 24 bytes; the increments and the doubling equal their integer definitions for every block; the CCM blocks decode to the nonce, lengths and counter they were built from, for every nonce and tag length offered and every payload length and counter the length field holds; `write_all` leaves every buffer untouched or zero after a refused copy, for three buffers of up to 16 bytes | in scope |
| Fuzzing | the 38 `oxi_aes_*` functions | no crash, no access outside the buffers passed, and only the documented codes, over random sequences of calls, NULLs, lengths, overlaps and handles of the wrong mode. The target calls `oxi_init`, so it runs signed, from a script of the form of `run-drbg-handles.sh` | in scope |
| Miri | the unit tests of `oxicrypt-aes`, `oxicrypt-cmac` and `aes.rs` | no undefined behaviour on the paths they run; tests that start a child process are skipped by name. The `aes.rs` tests run one in each process with `fault-injection`, as the DRBG tests of `oxicrypt-ffi` do, and their setup installs the fixed seed draw those tests use, since Miri cannot run the entropy source | in scope |

With XTS the same checks cover its functions: its four C functions join the fuzz target, its tests run under Miri, and Kani proves its length limits and that its multiplication by α equals the definition of IEEE Std 1619-2007 §5.2 for every block.

The same checks cover the record keys. Their twelve C functions join the fuzz target, which also asserts that no two successful seals of one TLS 1.2 handle return the same explicit bytes. Their unit tests run under Miri. Kani proves four things in `oxicrypt-aes`, each listed in `scripts/check-kani-proofs.sh`: `tls13_nonce_is_iv_xor_sequence`, that the IV equals the definition of RFC 8446 §5.3 for every IV value and sequence number; `tls12_nonce_and_aad_match_definition`, the same for the IV and the 13 bytes of additional data of TLS 1.2; `record_lengths_accept_exactly_the_stated`, that the length checks of both versions accept exactly the lengths this document states; and `tls13_padding_scan_finds_last_nonzero`, that the scan returns the last byte that is not zero and its position, or none, for every plaintext of up to 24 bytes.

**Tests that can pass on broken code.** Four tests or checks of today's code are strengthened (issue #318). The test of the C result codes compares each `ModeError` variant with its own expected code, and not only with the others. CI requires a `PASS` line for every test of this family that exists only under `fault-injection`, the new ones included, so a test that stops being compiled fails the build. The key-wrap wipe test asserts only over bytes that exist. The encoding of the length of CCM's associated data becomes a function of its own, so that Miri can test its six-byte form without 65 KB of data.

A Kani proof shows that a result is correct. It does not show that code runs in constant time. The shared overlap check is proved under `prd/drbg.md`. Its proof of `span` asserts today's codes, and is rewritten for the codes of step 1.

The `compile_fail` doctests of `oxicrypt-aes`, `oxicrypt-cmac` and `oxicrypt-drbg` each name an error code, which only nightly rustdoc compares. The 13 testing-interface doctests of `oxicrypt-drbg` name none today and gain theirs in this change. CI runs the doctests of those three crates and of `oxicrypt-module`, which holds the `Rbg` one, on nightly: each package by itself, under the default features and, for the three that have it, again with `testing-interfaces`, so that a doctest that fails for the wrong reason is caught by its feature-on half.

## Comments

Every source file this change touches meets the **Comments** rules of `AGENTS.md` when the change lands, over the whole file and not only its changed lines. A comment that is none of the kinds those rules list is removed. A comment that claims a property is backed by a test that fails without it, says that the property is unproven, or is removed.

Known corrections: the CMAC self-test names and comments cite examples in SP 800-38B Appendix D, and the AES ones cite FIPS 197 Appendix C; both documents now refer the reader to NIST's published example values, and the names say that. The S-box comments cite FIPS 197 figures that are now Tables 4 and 6. The inverse-cipher key-wrap functions cite SP 800-38F §6.4, which does not exist; they cite §5.1 with §6.2 or §6.3. The second KWP case is Algorithm 5 step 5, not step 6. CCM's tag-only ciphertext is the encrypted MAC, `T XOR MSB(S0)`, not `T`.

## Security Policy

The Security Policy is held outside this repository. Its edits are one pull request there for the family, and a second for the XTS statements if a release ships without XTS. Each merges together with the change it describes, and the criteria that read the policy run against that revision.

- **GCM IVs (IG C.H, SP 800-38D §9.1).** This statement is about the GCM encryption service, whose IVs the module generates; the IVs under which the TLS record keys seal are built from a sequence number, as "TLS record protection" states. Every IV of the GCM encryption service is a direct 96-bit draw, never an increment of an earlier one. No DRBG state is kept across a restart, so a loss of power does not replay a sequence of IVs. The chance that two random IVs are equal is bounded by the 2^32 limit on encryptions. The count of encryptions is lost with the process unless the operator carries it.
- **GMAC.** An empty plaintext is a supported GCM length. No separate GMAC claim is made.
- **ECB.** It leaves the approved services table. It is named as an algorithm tested through ACVP that no service of the signed library offers.
- **Operator rules,** one section: CBC IVs are unpredictable, with the two methods of SP 800-38A Appendix C; no CTR counter block repeats under a key, across messages, processes and restarts, or by wrapping; the same key bytes are never used for two modes, two CCM tag lengths or two CMAC lengths; a CCM nonce is never repeated; GCM and CCM counts are summed across instances, processes, forked children and restarts; the KEK is secret; failed GCM, CCM, CMAC, KW and KWP verifications are limited by the operator, since the module does not count them; at most 2^48 CMAC messages under a key.
- **XTS (SP 800-38E, IG C.I), when it ships.** The two rows of the approved services table, and the mode in the key and zeroization tables. The statement C.I prescribes, word for word, with its note on concatenated key components (SP 800-133r2 §6.3 method 1). A CKG entry for that method, put to the laboratory, since the operator does the concatenating (laboratory question Q10). The module checks that the two halves differ and enforces the limit of 2^20 blocks. The two self-tests join the self-test list with their key size, directions and partial block, every total that counts them changes, and `ACVP-AES-XTS` joins the list of tested algorithms. Operator rules: storage devices only; one key scope for each key, across key objects, processes and restarts, with one data unit length; data unit numbers are consecutive from any first number and do not wrap; how data units map to the device is documented; at most 2^44 blocks for each key and 2^36 recommended, as the draft revision of SP 800-38E has it; XTS does not detect changed data.
- **CCM with an empty payload.** Accepted, with the two sentences of SP 800-38C that support it and the step that contradicts them. The statement that encryption of an empty payload gives `C = T` is corrected to the encrypted MAC.
- **CCM failures.** A malformed input and a wrong tag return one error after the same work.
- **Output and the error state (ISO/IEC 19790 §7.3.3).** Every function reads the state after its last computation. The two passages that say a running call may complete and return its output, in §2.3 and §4.6, are replaced for this family: a failure after that last read, or after the check before a C copy, is not seen, and the output may still be released. The lists of buffers zeroized on failure gain the encryption side of CBC, GCM and CCM.
- **Keys.** Each is set in place, and the statement that constructors leave an unwiped copy is replaced: no module function moves a key, and a Rust caller that moves one may leave a copy. Cipher state held in registers and scalar locals inside one block operation is disclosed as outside what the module can zeroize.
- **Handles.** The description of `OxiHandle` no longer covers AES handles, which have a mode header and need exclusive use to be freed.
- **Non-service functions.** The hidden `EcbKey` functions are described as they are. The five raw functions leave the production build. The statement that the per-block functions do not repeat the state check is corrected: they do.
- **Processor acceleration (IG 2.3.C).** `prd/module.md` lists the statements on the setting, the accelerators claimed, the implementations per algorithm, their self-tests and register contents, and quotes the known list. This family supplies the rows of the implementation table that "Accelerated implementations" names, AES-NI as the accelerator its block function uses, and carry-less multiplication as the instructions of its accelerated GHASH multiplication, which the known list does not name. The self-test list states that each implementation of the AES block function runs an AES-256-GCM known answer of its own, and gives the total of the AES group as the algorithm self-tests plus one per implementation.
- **Key transport (IG D.G).** The GCM and CCM rows cite SP 800-38F.
- **Names.** `kw_wrap_inverse` and its three siblings, and `ctr`, under their real names. KWP's integrity check is described as it is: four bytes, a length range and the padding.
- **TLS record protection (IG C.H Scenario 1, IG D.C).** Four rows of the approved services table, AES-128-GCM and AES-256-GCM under TLS 1.2 and under TLS 1.3, each with its Rust and C functions and its profiles. The statement that the module is compatible with the record protection of TLS 1.2 and of TLS 1.3 and supports the AES-GCM cipher suites of SP 800-52 Rev. 2 section 3.3.1 at those two key sizes, with the suites listed. The two rows of a TLS version, and that version's part of the compatibility statement, enter the policy when the version is claimed as Open risk R4 requires, and not before. This is a rule for the submission and is not policy text: the module is not submitted for validation while the record functions of a version are callable in the approved mode and that version is not claimed. ISO/IEC 19790 [02.21] lets no service that is not approved be used in the approved mode, and IG C.H asks that compliance be shown for each of the two protocols a module supports. All four services are callable wherever GCM is, so both versions are shown before the module is submitted. How each IV is built, in the words of the Standards rows. That the sequence number is held and advanced inside the module, starts at 0 and cannot be set. That a key refuses to seal after 23,726,566 records and to open after 2^64 − 1, the first long before its sequence number would wrap and the second just before, and that the application then rekeys, or runs a new handshake under TLS 1.2, and sets a new record key. That the key and IV values are entered by the application that negotiated them, and that path ii of C.H Scenario 1 is the one by which compliance is to be shown. That no part of TLS other than the approved algorithms and the key derivation functions has been tested by the CAVP and CMVP. The duties the calling TLS implementation keeps, as "What the TLS implementation keeps" lists them. The statements C.H asks of the Validation Test Report, on compatibility, on the counter and its exhaustion and on restoration, are given to the laboratory in the same words. The policy nowhere says that no function builds a GCM IV for a protocol.
- **TLS record keys, guidance to the operator (§11.3).** After a loss of power, or the end of the process for any reason, a new key is established by a new handshake: a record key is never saved, restored or carried to another process. A record key serves one direction of one connection. Every setter is given key material that was newly established and that no setter has had before for sealing: the same key bytes are never set to seal a second time, in another record key or in the same one, which would start again at 0, and never in a seal key and a `GcmKey`. The module cannot see this and does not enforce it. The peer's open key holds the same bytes, as the protocol requires. An application whose seal or open fails ends the connection, and sends its alert on the first failure. The one exception is an open that returns `TagMismatch` on a TLS 1.3 key that is still skipping rejected early data and that the failure has not closed, which `records_left` shows by being above 0: the application drops that record and continues. An application whose key returns `KeyExhausted` at its limit rekeys, or under TLS 1.2 runs a new handshake, and sets a new record key, or ends the connection.
- **TLS record keys, SSPs and self-tests.** The traffic key and its IV value join the SSP table as CSPs entered by the application and zeroized when the key is set again, dropped or freed; the sequence number is listed as not secret. The four self-tests join the self-test list with their key sizes and directions, and every total that counts the AES group changes.
- **Failed opens.** The module closes a record key at its first failed open. The one exception is a TLS 1.3 key set to skip rejected early data, which tolerates records that do not verify, up to the number of bytes the application set, until its first record opens. The operator rule on failed GCM verifications names record keys as the exception.

## This revision

Everything below is measured against release 0.28.0. `OXI_ABI_VERSION` stays 4. No C symbol is removed or changed in signature.

**TLS record keys are an addition.** `Tls13RecordKey` and `Tls12RecordKey` in `oxicrypt-aes`, four values of `Service`, four power-up self-tests, twelve C functions and two handle types with twelve lines appended to `crates/oxicrypt-ffi/abi/v4.txt`, and two types and ten methods in the `oxicrypt` crate. `oxicrypt-aes` depends on `oxicrypt-platform`. One thing breaks for a caller: a Rust `match` on `Service` with no wildcard arm must name the four new values. `oxi selftest` lists four more entries in the AES group.

**The family's comparisons move to `oxicrypt_module::ct_eq`.** No result, code or signature changes. The private functions `ct_eq` of `oxicrypt-cmac` and `ct_eq8` and `difference` of `oxicrypt-aes` are removed.

The removal of `accel-aes` ("Accelerated implementations") breaks a build that names it, as `prd/module.md` states. The crate-level functions of `oxicrypt-aes-accel` are replaced by the modules `aes_ni` and `pclmul`, whose serving functions return `false` until the module's self-test has passed in the process, and the crate depends on `oxicrypt-zeroize`. A caller who changes nothing runs the portable AES code, as a default build does today.

**The texts of two errors are corrected.** In release 0.28.0 the text of `InvalidPayloadLength` speaks only of a payload that is too long, and is also printed for an empty ECB or CBC input; the text of `LengthMismatch` speaks only of the output buffer, and is also printed for a short KW input, an empty KWP plaintext and an XTS input of the wrong length. Both texts, in `oxicrypt-aes` and in the `oxicrypt` crate, name every cause ("Error texts"). No variant, code or result changes.

`CHANGELOG.md` states each of these that changes what a user of the module sees.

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
- TLS record limit: a record key refuses to seal past 2^24.5 records and reports the records left. Rejected: the 2^64 wrap alone, which IG C.H requires and which leaves the limit of RFC 8446 §5.5 to every caller.
- Record keys, not a nonce function (rule 2): the module seals and opens whole records. Rejected: a function that returns the next IV, or a GCM encryption that takes a sequence number, either of which lets a caller pair a key with an IV the module did not count.
- One direction for each record key (rule 2): fixed when the key is set. A key that both sealed and opened would need two sequence numbers and would let one be mistaken for the other.
- The sequence number (rule 2): starts at 0 and cannot be set, in either direction. Rejected: a setter for resumed or migrated connections, which is the IV restoration that IG C.H Scenario 3a answers with a new key.
- TLS 1.2 explicit bytes (rule 2): the sequence number, by RFC 9325 §7.2.1. Rejected: a caller-chosen or random value, which RFC 5288 allows.
- Failed opens (rule 2): the first one closes the key. Rejected: no rule in the module, which leaves RFC 8446 §5.2 to every caller.
- Skipping rejected early data (rule 2): a TLS 1.3 open key can be set to tolerate records that do not verify, bounded in bytes of record body and ended by the first record that opens, as RFC 8446 §4.2.10 describes. Rejected: no such key, which a server that rejects early data cannot use; a bound in records, which the byte limit of the protocol does not give; a tolerance that lasts after a record has opened, which would accept forgeries for the rest of the key's life. The bytes counted are those of the record body, which is all a receiver can measure of a record it cannot open.
- A seal that fails after its number is taken (rule 2): closes the key. Rejected: a spent number, which silently breaks every later record at the peer; a number returned to the key, which a failure in the middle of an encryption could turn into a second encryption under one IV.
- TLS 1.3 padding scan (rule 2): one pass with no branch on a byte, so that timing does not tell the padding length that padding is there to hide. Rejected: a scan back from the end, as RFC 8446 §5.4 describes the result.
- Header bytes on open (rule 2): the type and version bytes are authenticated as received and not compared with constants, in both versions. A wrong byte fails the tag.
- Result codes of a record key (rule 2): `KeyExhausted` for a key at its seal limit, at the wrap, closed by a failed seal, or closed by failed opens, each of which is a limit on the key's use that is spent; `InvalidInput` for a key of the other direction, a key of another process, content type 0 and a record with no content type, none of which an existing code names. No code is added.
- Another process (rule 2): refused in both directions. Rejected: refusing the seal alone, which leaves two processes opening one stream with two sequence numbers.
- Key sizes and services (rule 2): AES-128 and AES-256, the sizes of the AES-GCM cipher suites of SP 800-52 Rev. 2 section 3.3.1, as four services of their own so that the Security Policy and the profiles can name TLS record protection apart from GCM with a random IV. Each follows the profile admission of the GCM service of its size; the admission of the TLS key derivation services is `prd/tls-kdf.md`'s.
- Record-key self-tests (rule 2): four, so that the IV and additional-data construction of each version and direction runs at power-up, as the XTS tests do for its tweak arithmetic. IG 10.3.A requires none beyond the GCM tests.
- C record handles (rule 2): one call at a time with `Busy = 32`. Rejected: an atomic sequence number shared by concurrent calls, which would seal records in an order the caller cannot know.
- A wrong tag and a record with no content type (rule 2): different results and different times. The first is refused before decryption, and only the holder of the key can make the second, so nothing is hidden by making them alike.
- Length and buffer codes of a record key (rule 2): those the modes of this document use. `InvalidPayloadLength` for content or a record over its limit, `LengthMismatch` for a record whose length field is wrong, and for a short output buffer `LengthMismatch` in Rust and `BufferTooSmall = 11` in C, as KWP has it.
- One C constructor for the TLS 1.3 open key (rule 2): `skip_bytes` of 0 is the key of `set_open_key`, and any other value the key of `set_open_key_skipping`.
- Self-test key sizes (rule 2): AES-128 for TLS 1.3, the key size of the published trace, and AES-256 for TLS 1.2, so that both key sizes of the record services run at power-up.
- The sequence number is not secret (rule 2): it is the count of records on the connection, which an observer of the connection has. The key and the IV value are the secrets, by IG C.H Additional Comment 10.
- Error texts (rules 2 and 10): one text for each variant, a clause for each cause with its action. Rejected: a variant for each cause, which adds result codes to the C interface for conditions the existing codes already mean. One text serves every cause, so the text printed for an empty CBC input also holds the clause on a payload that is too long; the test is that each clause carries its own action.
- Tag tests (rule 2): every bit of the tag, for GCM, for CCM at each tag length a key can be set for and for both record opens. The GCM and CCM tests are written before the comparison they guard is replaced.
- The source of the long GCM answers (rule 2): the generator of the TLS 1.2 record vectors, which shares no code with the module and reproduces a NIST-issued vector before it writes. Rejected: a second tool for one test.
- The family's comparisons: moved to `oxicrypt_module::ct_eq` in this revision, as `prd/module.md` rules, with KWP's combined check named as the one that stays.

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
| R1 | The laboratory or CMVP does not accept a CCM decryption that returns an empty payload | the question, with both sentences and the step, put to the laboratory before submission; refusing empty payloads in both directions is one length check (laboratory question Q5) |
| R3 | The inverse cipher of each AES block implementation is self-tested as one raw block decryption, which the example of IG 10.3.A Resolution item 1.c accepts. A laboratory may read GeneralNote5 as asking for a known answer of a mode that uses the inverse cipher, on each implementation | the question put to the laboratory before submission. If it asks for one, each block-function entry also runs the KW inverse-cipher known answer on its implementation: `kw_wrap_inverse_core` and `kw_unwrap_inverse_core` (`crates/oxicrypt-aes/src/kw.rs`) are crate-private and generic over `BlockCipher`, as the GCM cores are, so the entry needs no new core and adds no entry to the list (laboratory question Q6) |
| R4 | IG C.H path ii asks the laboratory to check a TLS implementation that relies on the module against an independent one. The module holds none | a TLS implementation built on the record keys and the TLS key derivation services, shown to the laboratory against an independent peer for TLS 1.2 and for TLS 1.3, each separately, with a record of each session that was established; without one for a version, that version's two services are not claimed, and the module is not submitted while they are callable in the approved mode (laboratory question Q7) |
| R5 | The ACVP registration of AES-GCM may need to declare IV generation by TLS for the record keys. The harness registers `ivGenMode` "8.2.2", the construction of the GCM encryption service. `NIST.ACVP.draft-celi-acvp-symmetric` 7.3 allows "8.2.1" and "8.2.2", which it describes as "the deterministic construction defined in SP 800-38D section 8.2.1 or the RBG-based construction defined in SP 800-38D section 8.2.2". It does not mention TLS, so it does not say whether the record keys need "8.2.1" registered as well | put the registration to the laboratory before submission. A change is to the harness's registration and to no interface (laboratory question Q8) |
| R6 | A laboratory may ask how the skipping of rejected early data is bounded, or hold that the bound belongs to the application | the question put to the laboratory with RFC 8446 §4.2.10 and this document's rule; the skipping is not removed on its answer, since a TLS 1.3 server needs it, and a change of who counts the bytes is an amendment of this document (laboratory question Q9) |

## Out of scope

- An AES without a secret-indexed table, whether bit-sliced or with a computed S-box. It removes the one access that depends on a secret, and needs its own specification and measurements.
- GCM IVs built by a protocol other than TLS 1.2 and TLS 1.3: IPsec, SSH, MACsec and the rest of IG C.H Scenario 1.
- DTLS, whose records carry their own sequence numbers and may arrive out of order, and QUIC.
- The rest of TLS: the handshake, alerts, fragmentation, the choice of padding and of when to rekey. The TLS key derivation functions are in `prd/tls-kdf.md`.
- Record protection with AES-CCM or with ChaCha20-Poly1305, record keys of 24 bytes, and sealing or opening a record in place.
- Saving, restoring or exporting a record key or its sequence number.
- Generating XTS keys, the key backup format of IEEE Std 1619-2007 clause 7, XTS on the accelerated path beyond the block function it already offers, and any on-disk format.
- SP 800-38E Revision 1. It is a draft that moves the reference to the 2025 edition of the IEEE standard. XTS is checked against it when it is final.
- The acceleration setting, the list of implementations, the validated configuration and the testing of both executions: `prd/module.md`.
- A new review of the code of `oxicrypt-aes-accel` beyond what the rules of `prd/module.md` change in it. A further accelerated implementation of either operation arrives by the steps of "Adding an implementation" there.
- The DRBGs that supply the GCM IV, and the shared range check, in `prd/drbg.md`.
