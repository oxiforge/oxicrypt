# oxicrypt-ffi fuzz targets

A cargo-fuzz crate, outside the main workspace, that fuzzes the C interface through the static library `liboxicrypt_ffi.a`.

## drbg_handles

Drives every DRBG function of `include/oxicrypt.h` (the nine typed handles, the nine `_new_rbg` constructors and the `oxi_drbg_*` functions) and the busy-hold, allocation-failure, busy-draw and freed-bytes hooks of `include/oxicrypt-test.h`, over sequences of calls decoded from the input: NULL pointers, lengths at and past each bound, ranges past the end of the address space, and buffers that overlap each other or the handle. It fails when a call returns a code its documentation does not name, writes to a failed call's output or to an input, or writes outside its output. AddressSanitizer is built into the library as well as the target, so it also reports an access by the library outside the buffers passed.

The target calls `oxi_init`, which runs the integrity self-test, so it only runs signed. `cargo fuzz run drbg_handles` stops in `build.rs` unless `OXICRYPT_FFI_STATICLIB_DIR` names a built `liboxicrypt_ffi.a`, and a target built that way runs unsigned and fails at `oxi_init`. Use the script, which builds the instrumented library and the target, signs the target with a key pair generated in the run directory, and runs it:

```text
crates/oxicrypt-ffi/fuzz/run-drbg-handles.sh <dir> [libFuzzer argument ...]
crates/oxicrypt-ffi/fuzz/run-drbg-handles.sh <dir> -max_total_time=3600
crates/oxicrypt-ffi/fuzz/run-drbg-handles.sh --coverage <dir>
```

`<dir>` must lie outside the source tree. It holds the key pair (`keys/`), the signed targets (`bin/`), the corpus (`corpus/`), crash inputs (`artifacts/`) and, after `--coverage`, the per-function call counts of the corpus (`coverage/functions.txt`). `--coverage` exits non-zero, and names them, when the corpus never enters an `oxi_drbg_*`, `_new_rbg` or typed-handle DRBG function that `include/oxicrypt.h` declares. Delete it when the run is over: it holds a private key.

Requires a nightly toolchain and `cargo-fuzz`, and for `--coverage` the `llvm-tools` component and `python3`.
