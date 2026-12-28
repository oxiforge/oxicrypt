# oxicrypt-ffi fuzz targets

A cargo-fuzz crate, outside the main workspace, that fuzzes the C interface through the static library `liboxicrypt_ffi.a`. Its targets are `drbg_handles`, `aes_handles`, `hash_handles`, `ecc_handles`, `rsa_handles` and `module_settings`. `fuzz_targets/shared.rs` holds what they share.

## Running a target

Each target calls `oxi_init`, which runs the integrity self-test, so it only runs signed. `cargo fuzz run` stops in `build.rs` unless `OXICRYPT_FFI_STATICLIB_DIR` names a built `liboxicrypt_ffi.a`, and a target built that way runs unsigned and fails at `oxi_init`. Use the target's script, which builds the instrumented library and the target, signs the target with a key pair generated in the run directory, and runs it. Every script runs `run-handles.sh`.

```text
crates/oxicrypt-ffi/fuzz/run-drbg-handles.sh <dir> [libFuzzer argument ...]
crates/oxicrypt-ffi/fuzz/run-drbg-handles.sh <dir> -max_total_time=3600
crates/oxicrypt-ffi/fuzz/run-drbg-handles.sh --coverage <dir>

crates/oxicrypt-ffi/fuzz/run-aes-handles.sh <dir> [libFuzzer argument ...]
crates/oxicrypt-ffi/fuzz/run-aes-handles.sh <dir> -max_total_time=3600
crates/oxicrypt-ffi/fuzz/run-aes-handles.sh --coverage <dir>

crates/oxicrypt-ffi/fuzz/run-hash-handles.sh <dir> [libFuzzer argument ...]
crates/oxicrypt-ffi/fuzz/run-hash-handles.sh <dir> -max_total_time=3600
crates/oxicrypt-ffi/fuzz/run-hash-handles.sh --coverage <dir>

crates/oxicrypt-ffi/fuzz/run-ecc-handles.sh <dir> [libFuzzer argument ...]
crates/oxicrypt-ffi/fuzz/run-ecc-handles.sh <dir> -max_total_time=3600
crates/oxicrypt-ffi/fuzz/run-ecc-handles.sh --coverage <dir>

crates/oxicrypt-ffi/fuzz/run-rsa-handles.sh <dir> [libFuzzer argument ...]
crates/oxicrypt-ffi/fuzz/run-rsa-handles.sh <dir> -max_total_time=3600
crates/oxicrypt-ffi/fuzz/run-rsa-handles.sh --coverage <dir>

crates/oxicrypt-ffi/fuzz/run-module-settings.sh <dir> [libFuzzer argument ...]
crates/oxicrypt-ffi/fuzz/run-module-settings.sh <dir> -max_total_time=3600
crates/oxicrypt-ffi/fuzz/run-module-settings.sh --coverage <dir>
```

`scripts/run-gates.py` runs each target that a change can reach once, before the change is complete, through `scripts/run-fuzz.sh <target>`. That script takes a fresh directory, lets the target run for 3,600 seconds, checks how the run ended, runs `--coverage` on the corpus it made, and deletes the directory. It calls the target's script with `--build`, which builds and signs both copies and runs neither, and then with `--built`, which runs one without a build.

`<dir>` must lie outside the source tree, and each target needs its own. It holds the key pair (`keys/`), the signed targets (`bin/`), the corpus (`corpus/`, which every script but `run-drbg-handles.sh` starts with 256 random inputs when it is empty), crash inputs (`artifacts/`) and, after `--coverage`, the per-function call counts of the corpus (`coverage/functions.txt`). `--coverage` exits non-zero, and names them, when the corpus never enters a function of the target's family that `include/oxicrypt.h` declares. Delete `<dir>` when the run is over: it holds a private key.

Requires a nightly toolchain and `cargo-fuzz`, and for `--coverage` the `llvm-tools` component and `python3`.

AddressSanitizer is built into the library as well as the target, so it also reports an access by the library outside the buffers passed.

## drbg_handles

Drives every DRBG function of `include/oxicrypt.h` (the nine typed handles, the nine `_new_rbg` constructors and the `oxi_drbg_*` functions) and the busy-hold, allocation-failure, busy-draw and freed-bytes hooks of `include/oxicrypt-test.h`, over sequences of calls decoded from the input: NULL pointers, lengths at and past each bound, ranges past the end of the address space, and buffers that overlap each other or the handle. It fails when a call returns a code its documentation does not name, writes to a failed call's output or to an input, or writes outside its output.

## aes_handles

Drives every `oxi_aes_*` function of `include/oxicrypt.h` over sequences of calls decoded from the input: live, NULL, freed-and-replaced and wrong-mode handles, NULL pointers, lengths on both sides of each limit, ranges past the end of the address space, and buffers that overlap each other or a handle, up to its last byte. The DRBG handles a GCM seal draws from are also NULL, never instantiated, held by another call, or due a reseed whose draw is busy. The TLS record keys are also built for the other direction, held as another call would hold them, closed by a record that does not verify, or at or one before the limit on their records; the hold and the record number are set through the functions of `include/oxicrypt-test.h`.

The target predicts the code of every call from the header's order of checks, and fails when the call returns any other. It also fails when:

- a failed call writes to an output, or any call writes to an input or outside its outputs;
- what a seal, encryption, wrap or CMAC made does not open to its plaintext, or an input that none of them made is accepted, including one made under another key or tag length or for another function of the mode;
- the count a GCM or CCM key reports differs from what its calls have spent: one for each GCM encryption, and the block-cipher calls of SP 800-38C for each CCM operation;
- an open accepts a TLS record sealed under another key or IV value: every sealed record is offered, at its own number, to an open key that differs in one bit of the key and to one that differs in one bit of the IV value;
- the count a TLS record key reports differs from the records it has left. The count of a held key is read when the hold is released, so a refused call that took a number is found;
- a TLS record is sealed under any number but the next, which an open key moved to that number then refuses, or an open accepts a record under a number that is not its own;
- two successful seals of one TLS 1.2 handle write the same 8 explicit bytes;
- the header of a sealed record, or the content type an open returns, is not the one due, or an open leaves anything but zeros where the type and the padding of a TLS 1.3 record were;
- a free releases a handle of another mode, or releases a handle without zeroizing all of it.

To add a function, add its entry to `CONSTRUCTORS`, `FREES` or `OPERATIONS` in `fuzz_targets/aes_handles.rs`. The entry declares the symbol too. A new mode is also a variant of `Mode`.

Not covered, because the profile and the module state belong to the whole process and the target keeps both fixed:

- `AlgorithmRestricted = 6`: the target runs under profile 0, Unrestricted.
- `NotOperational = 1` and `EntropyUnavailable = 33`, and the zeroizing of outputs already copied when the module fails during a call: the module stays operational, and the DRBG handles draw from a fixed seed stream, so that a crash input reproduces.
- `Internal = 255`: AddressSanitizer stops the run when an allocation fails.
- Handles used by two threads, or inherited across a fork.
- A length that its function accepts but that is above 2^17 bytes, which the target puts no memory behind.
- A TLS 1.3 record that verifies and holds no content type. The seal refuses type 0, so no call of the C interface makes one.
- The successful open of the last record an open key may process, number 2^64 − 2. A seal key stops at 23,726,566 records, so no call makes a record of that number. The target opens none there, and finds `KeyExhausted` on a key moved to its limit. The test `record_key_failed_opens` in `crates/oxicrypt-aes/src/record_key_tests.rs` opens that record and then finds the key exhausted, for both versions.
- The formula that makes a record's IV from its number. A seal and an open share it, so an error in it passes the round trip. The Kani proofs `tls13_nonce_is_iv_xor_sequence` in `crates/oxicrypt-aes/src/tls13_record.rs` and `tls12_nonce_and_aad_match_definition` in `crates/oxicrypt-aes/src/tls12_record.rs` compare it with its definition. In TLS 1.2 the target also checks that the explicit bytes, the last 8 of the IV, are the record's number.
- A CBC, CTR or XTS key constructor that ignores part of its key: those modes authenticate nothing, so another key opens a ciphertext to other bytes and not to a refusal. The vectors of the module's own tests cover it.
- A KWP ciphertext whose integrity value has the right 4-byte prefix and a wrong length indicator or non-zero padding. Every KWP ciphertext the target offers was either made by a wrap or fails at the prefix, so an unwrap that skips the other two checks goes unreported. The tests `kwp_unwrap_single_exit_masked_padding`, `kwp_unwrap_single_block_masked_padding` and `kwp_check_internal_refuses_each_fault` in `crates/oxicrypt-aes/src/kw.rs` cover them.

## hash_handles

Drives every hash, HMAC and SHAKE function of `include/oxicrypt.h` over sequences of calls decoded from the input: the 19 one-shot functions, the seven one-shot HMAC verifications, and the constructors and the update, finalize, verify, squeeze and free functions of `OxiHash`, `OxiHmac` and `OxiShake`. Handles are live, held, squeezing, finalized, NULL, of another of the three types, or an AES key handle. Pointers are NULL, lengths lie on both sides of each block, digest, key and request limit, ranges pass the end of the address space, and buffers overlap each other or a handle, up to its last byte. A received MAC is the right one, the right one with a bit changed, or any range.

The target predicts the code of every call from the header's order of checks, and fails when the call returns any other. It also fails when:

- a failed call writes to its output, or any call writes to an input or outside its output;
- a verification returns `0` for anything but the MAC the one-shot function gives, or another code than `22` for a wrong MAC of the right length;
- a digest, MAC or output of a handle, over a message split across updates, differs from that of the one-shot function, or the reverse;
- a finalize succeeds, or a verification gives an answer, on a finalized handle;
- a free releases a handle of another type, or releases a handle without zeroizing all of it.

The inputs compared before and after a call are the data, the key and the received MAC. The comparison of outputs is between a handle and the one-shot function of the same library, so an error common to both passes it. The known-answer test `tests/c-integration/test_hash_known_answers.c` ties both to vectors NIST issued and, for HMAC, also to vectors computed independently of the module.

To add an algorithm, add its line to `algorithms!` in `fuzz_targets/hash_handles.rs`, which declares its functions too.

Not covered:

- `AlgorithmRestricted = 6` and `NotOperational = 1`: the target runs under profile 0, Unrestricted, on an operational module.
- `Internal = 255`: AddressSanitizer stops the run when an allocation fails.
- Handles used by two threads, or inherited across a fork.
- `InvalidInput = 5` for a message past its length bound, of at least 2^61 − 65 bytes.

## ecc_handles

Drives the ten `oxi_ecdh_*` functions of `include/oxicrypt.h`, the four retired ones included, and the two ECDSA verification functions over sequences of calls decoded from the input. Key handles are live, NULL or of the other curve. DRBG handles are live, held, NULL, never instantiated or, for P-384, too weak. Pointers are NULL, ranges pass the end of the address space, a message is longer than `PTRDIFF_MAX`, and buffers overlap each other or a handle, up to its last byte. A public key is one of several points of the curve, the same with a byte changed, zeros, ones, or any bytes. A signature `(r, s)` is one of the two known of each curve, or `(r, n - s)` for it, with the same changes.

The target predicts the code of every call from the header's order of checks, and fails when the call returns any other. It decides from the equation of the curve whether a public key is valid. It takes a signature for a mismatch when it is none of the known ones, on the assumption that an input never holds another key, message and signature that verify. It also fails when:

- a failed call writes to an output, or any call writes to an input or outside its outputs;
- a shared-secret call on a key of its curve leaves the handle live, its pointer other than NULL, or a byte of the handle not zeroized;
- a call or a free on a key of the other curve, a refused key generation on a DRBG handle, or a retired function changes a byte of the handle;
- a shared-secret call succeeds and writes no secret, or two keys do not agree on their shared secret, each computed from the other's public key;
- a verification accepts anything but the known signatures.

An input ends once at least four of its calls have generated a key, computed a shared secret or verified a signature, which bounds its time.

Not covered:

- `AlgorithmRestricted = 6` from a function that is not retired, and `NotOperational = 1`: the target runs under profile 0, Unrestricted, on an operational module.
- `RbgOutputRejected = 35`, `ConditionalTestFailed = 3` and `EntropyUnavailable = 33`, and a DRBG whose reseed is due: the DRBG draws from a fixed seed stream and is not used long enough to need a reseed.
- `Internal = 255`: AddressSanitizer stops the run when an allocation fails.
- Handles used by two threads, or inherited across a fork.
- `InvalidInput = 5` for a message past the hash function's length bound.
- An error common to both sides of a key agreement. The known-answer tests of `oxicrypt-ecdh` cover it.

The tests in `crates/oxicrypt-ffi/src/ecc/` reach the codes of the first three.

## rsa_handles

Drives the eighteen RSA verification functions of `include/oxicrypt.h`, `oxi_rsa_pkcs1_v15_verify_*` and `oxi_rsa_pss_verify_*`, over sequences of calls decoded from the input. The modulus, the public exponent, the message and the signature are those of a valid signature, changed, replaced, or, for the signature, the same number plus the modulus. Pointers are NULL, ranges pass the end of the address space, a message is longer than `PTRDIFF_MAX`, and buffers overlap each other.

The target predicts the code of every call from the header's order of checks, and fails when the call returns any other, so a verification that accepts anything but the known signature fails it. The assumption is that an input never holds another valid signature, which takes the private key to make. It also fails when a call writes to an input.

The valid signatures are those of the empty message in `crates/oxicrypt-ffi/src/rsa/signatures.rs`, one for each function, made with OpenSSL under the exponent 2^64 − 1.

Not covered:

- `AlgorithmRestricted = 6` and `NotOperational = 1`: the target runs under profile 0, Unrestricted, on an operational module.
- `InvalidInput = 5` for a message past the hash function's length bound.
- A valid signature of a message that is not empty. The tests in `crates/oxicrypt-ffi/src/rsa/` verify some.

## module_settings

Drives `oxi_init`, `oxi_init_accel`, `oxi_active_profile`, `oxi_active_acceleration`, `oxi_implementation_count`, `oxi_implementation_info` and `oxi_secret_eq` over sequences of calls decoded from the input: profile and setting codes in and out of range, NULL pointers, indexes on both sides of the count, and pairs of byte strings, separate, overlapping or past the end of the address space. It fails when a call returns a code other than that of its first failing check, when a refused `oxi_implementation_info` writes to a target, when `oxi_secret_eq` returns `0` for ranges that differ or another code for ranges that hold the same bytes, when it writes to a range, or when a reader returns anything but the profile and setting of the call that initialised the module.

The module initialises once per process, so the inputs of a run before the first initialisation meet it powered off and the later ones operational. The target prints `module initialised` when it happens. An input that fails after an earlier one initialised the module may need that input to reproduce. The error state is not reached: the target's power-up does not fail.
