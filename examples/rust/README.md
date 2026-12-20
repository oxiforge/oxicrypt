# Rust

There are two ways to use oxicrypt from Rust. Each has a small Cargo project here to copy, and both programs do the same work: they start the module, hash, sign and verify with ML-DSA-87, and establish a shared secret with ML-KEM-1024, checking each result against the line [`examples/README.md`](../README.md) expects.

| | Signed library (recommended) | Compiled in |
|---|---|---|
| Project | [`library/`](library/) | [`embedded/`](embedded/) |
| Depends on | the `oxicrypt` crate, which holds no module code | `oxicrypt-module`, `oxicrypt-integrity` and the `oxicrypt-*` crate of each algorithm |
| Where the module is | in the shared library of a release bundle, a separate file your program must find each time it runs | in your program |
| What is signed | the library, by the project's release key; your program never is | your program, by you, after every build |
| How the module is updated | replace the library with one of a later release that has the same ABI number | raise the crate versions, rebuild, sign again |
| When to choose it | unless you have a reason not to | when you cannot ship a shared library with your program |

The next six sections are the signed library. [The module compiled into your program](#the-module-compiled-into-your-program) is the second way.

Prerequisites: Rust 1.95 or later and a C linker. The signed library also needs the library bundle for your platform, and the last step of its how-to the CLI archive.

Verified on Linux x86_64 with Rust 1.97.1, against the `linux-x86_64` library bundle and CLI archive of release 0.28.0.

This how-to gets a first call of each kind right; the [integration guide](../../docs/integration.md) covers the rest, and says which of its sections apply to each way. The code shown here is taken from inside the two programs, in functions that return a `Result`, which is what `?` needs.

## Get the bundle

Each release publishes, for each platform, a library bundle and a CLI archive of the same version, each with a `.sha256` file beside it:

```text
https://github.com/oxiforge/oxicrypt/releases/download/<tag>/oxicrypt-ffi-<tag>-<platform>.tar.gz
https://github.com/oxiforge/oxicrypt/releases/download/<tag>/oxicrypt-cli-<tag>-<platform>.tar.gz
```

`<tag>` is the release tag, `v` followed by the version, and `<platform>` is one of `linux-x86_64`, `linux-aarch64`, `macos-x86_64`, `macos-aarch64` and `windows-x86_64`. Download both archives and their `.sha256` files, check them and extract them, with `TAG` and `PLATFORM` set to yours:

```bash
TAG=vX.Y.Z                                                    # the release tag
PLATFORM=linux-x86_64                                         # one of the platforms above
base=https://github.com/oxiforge/oxicrypt/releases/download/$TAG
for f in "oxicrypt-ffi-$TAG-$PLATFORM.tar.gz" "oxicrypt-cli-$TAG-$PLATFORM.tar.gz"; do
    curl -fLO "$base/$f" && curl -fLO "$base/$f.sha256"
    sha256sum -c "$f.sha256"                                  # macOS: shasum -a 256 -c "$f.sha256"
    tar -xzf "$f"
done
DIR=$PWD/oxicrypt-ffi-$TAG-$PLATFORM                          # the library bundle
export PATH="$PWD/oxicrypt-cli-$TAG-$PLATFORM:$PATH"          # puts oxi on PATH for the last step
```

Your program accepts only a library that trusts the key you name when you build it. The project's release key is [`keys/release-integrity-verify.pub`](../../keys/release-integrity-verify.pub) in this repository, and its fingerprint is the SHA-256 of that file:

```text
sha256:ef4ff23cd2cdd5c9aa97576f928e874b149017485b3a0e74e45aee1155f248fe
```

Take the fingerprint from here and not from the bundle: the bundle's `BUILD-PROVENANCE.txt` names the key too, on its `  verify key:` line, but a bundle from somewhere else would name its own.

## Load and start the module

Copy [`library/`](library/), which is a whole project, and [`run.sh`](run.sh) into one directory, and from there build the program against the bundle:

```bash
cd library
mkdir out
export OXICRYPT_LIB_DIR="$DIR"
export OXICRYPT_LIB_FINGERPRINT=sha256:ef4ff23cd2cdd5c9aa97576f928e874b149017485b3a0e74e45aee1155f248fe
cargo run --release -- "$DIR" out
```

Its one dependency is the `oxicrypt` crate, which reads both variables at build time. `OXICRYPT_LIB_DIR` must be an absolute path. A linker error that cannot find `liboxicrypt_ffi.so` means it was not set. The crate cannot set the run-time search path of a program that depends on it, so the project's `build.rs` does:

```rust
        println!("cargo:rustc-link-arg=-Wl,-rpath,{dir}");
```

That is the directory the library had when you built. For a program you ship, put the library where its loader looks; [Shipping](../../docs/integration.md#shipping) has the choices. On Windows there is no such path: the DLL goes beside the program or on `PATH`. On macOS, point `OXICRYPT_LIB_DIR` at a directory that holds the `.dylib` files of the bundle and not its static library `liboxicrypt_ffi.a`, which the linker could take instead.

From the directory that holds `library/` and `run.sh`, `./run.sh "$DIR" library/out` builds and runs the program on every platform, and `./run.sh "$DIR"` uses a temporary output directory. When `OXICRYPT_LIB_FINGERPRINT` is not set, `run.sh` takes it from the bundle, which shows only that the bundle agrees with itself.

Starting the module is one call:

```rust
    let module = Module::init(Profile::Unrestricted).map_err(|e| refusal(&e))?;
```

It runs the library's power-up self-tests and integrity test, and returns a `Module` only when the module is operational and the library trusts the key you named. The services are methods of `Module`, so there is nothing to call before it has started. The profile is the set of algorithms the process may use ([table](../../docs/integration.md#what-the-library-is-and-is-not)). This program takes `Unrestricted`, every approved algorithm, because it hashes with SHA-256, which the two CNSA profiles do not admit; the repository's `README.md` starts with `Cnsa2` and SHA-384. The program prints the key's fingerprint to standard error as `verify key sha256:<hex>`; standard output stays the nine lines. On a library whose signed bytes were altered it prints this and exits 1:

```text
oxi_init returned 2: the module refused to start
integrity status 2
the module image does not match the signature recorded in it
```

On a library signed with another key it names both fingerprints.

## Hash

```rust
    let digest = module.sha256(b"abc").map_err(failed("oxi_sha256"))?;
```

prints

```text
sha256 abc ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
```

## Sign and verify

The fixed inputs, as [`examples/README.md`](../README.md) states them:

| Constant | Value |
|---|---|
| `MESSAGE` | `The quick brown fox jumps over the lazy dog` (43 ASCII bytes, signed with the empty context) |
| `SIG_FLIP_BYTE` | 0: the signature byte XORed with `0x01` before the second verification |
| `PERSONALIZATION` | `oxicrypt example` (16 ASCII bytes, the personalization string given to the DRBG) |

The program builds one of the module's DRBGs and has the module seed it; it supplies no seed and reads no entropy itself. Key generation draws from that DRBG, and the program never writes the secret key to a file:

```rust
    let mut rbg = module
        .drbg(DrbgKind::HmacSha256)
        .map_err(failed("oxi_hmac_drbg_sha256_new_rbg"))?;
    rbg.instantiate(PERSONALIZATION)
        .map_err(failed("oxi_drbg_instantiate"))?;
    say("drbg instantiated")?;

    let (pk, sk) = expect_ok("ml-dsa-87 keygen", module.ml_dsa_87_keygen(&mut rbg))?;
    let sig = module
        .ml_dsa_87_sign(&sk, MESSAGE, b"")
        .map_err(failed("oxi_ml_dsa_87_sign"))?;
```

After verifying the signature, and verifying it again with one byte flipped, it has printed

```text
drbg instantiated
ml-dsa-87 keygen ok
ml-dsa-87 verify ok
ml-dsa-87 verify-tampered rejected 22
```

22 is `OXI_RESULT_TAG_MISMATCH`, the number the C interface gives a signature that does not verify. The program writes the public key, the message and the signature to `out/pk.bin`, `out/message.txt` and `out/sig.bin`.

## Establish a shared secret

| Constant | Value |
|---|---|
| `CT_FLIP_BYTE` | 0: the ciphertext byte XORed with `0x01` before the second decapsulation |

Key generation and encapsulation draw from the same DRBG:

```rust
    let (ek, dk) = expect_ok("ml-kem-1024 keygen", module.ml_kem_1024_keygen(&mut rbg))?;
    let (ss, ct) = module
        .ml_kem_1024_encapsulate(&ek, &mut rbg)
        .map_err(failed("oxi_ml_kem_1024_encapsulate_rbg"))?;
```

The program then decapsulates the ciphertext, and decapsulates it again with one byte flipped. It prints

```text
ml-kem-1024 keygen ok
ml-kem-1024 decaps match
ml-kem-1024 decaps-tampered differs
ml-kem-1024 ss <64 lowercase hex digits>
```

The tampered ciphertext decapsulates without an error, to a different secret. FIPS 203 implicit rejection (§6.3) keeps a tampered ciphertext from revealing anything through the result; a real protocol detects the mismatch by key confirmation, not by an error from decapsulation. The program writes the encapsulation key, the decapsulation key and the ciphertext to `out/ek.bin`, `out/dk.bin` and `out/ct.bin`. On Unix `dk.bin` is readable and writable by its owner only; on Windows it takes the access control list of its directory. The crate's secret types zero the value's final resting place when they are dropped. The secret and decapsulation keys are boxed, so a move carries a pointer; moving a `SharedSecret`, which holds its 32 bytes inline, can leave an unzeroed copy in a dead stack frame or a register. The hex string the program prints for the shared secret is a `String`, which does not.

## Check your output against `oxi`

In the output directory, with the `oxi` from the first step on `PATH`:

```bash
cd out
oxi ml-dsa verify 87 --pk pk.bin --sig sig.bin message.txt        # exits 0
oxi ml-kem decaps 1024 --dk dk.bin --ct ct.bin                    # prints the program's ml-kem-1024 ss
```

Then the reverse direction, `oxi` encapsulating to the program's key and the program decapsulating:

```bash
oxi ml-kem encaps 1024 --ek ek.bin --ct oxi-ct.bin                # prints oxi's secret
cargo run --release -- "$DIR" decaps dk.bin oxi-ct.bin            # prints ml-kem-1024 ss <oxi's secret>
```

`../../run.sh "$DIR" decaps dk.bin oxi-ct.bin` does the same on every platform. `oxi` never overwrites a file, so a second pass through this section needs a fresh output directory or new output names.

Last, the one known answer from NIST: key generation from the seed of the ML-DSA-87 ACVP key-generation vector that [`examples/README.md`](../README.md) records, and the SHA-256 of the public key:

```bash
oxi ml-dsa keygen 87 --seed f7052fbb921759cd8716773ba6355630121d6927899fdda5768e2bc240fccb7b --pk nist.pk --sk nist.sk
oxi hash sha256 nist.pk
```

The second command prints

```text
40298270777d3306d2fcb6b4691d7a7ab799cd1069eea88f843cf0ec26d4b01f  nist.pk
```

the digest `examples/README.md` records. `scripts/release-archive-check.sh crosscheck <cli-archive> <library-archive>` runs the checks of this section against each example.

## The module compiled into your program

Here your program is the image the module checks when it starts. It must be built with a verifying key embedded and then signed with the matching private key, and until it is signed the module in it refuses to start. The commands are for Linux. Apple platforms and Windows also need link settings, and Apple platforms a code signature after this one; [Building and signing your own module](../../docs/integrity-signing.md) gives both and is the reference for everything in this section.

Install the signer and generate a key pair once, outside your source tree. Anyone who holds the private key can sign a program your builds accept, so keep it out of version control:

```bash
cargo install oxicrypt-integrity-sign
oxicrypt-integrity-sign --keygen ~/oxicrypt-keys
```

Copy [`embedded/`](embedded/), which is a whole project, and build it with the public half:

```bash
cd embedded
mkdir out
export OXICRYPT_INTEGRITY_VERIFY_KEY=~/oxicrypt-keys/integrity-verify.pub
cargo build --release
./target/release/oxicrypt-embedded-example out
```

The program is not signed yet, so the module refuses to start. The program prints this and exits 1:

```text
the module refused to start: FIPS power-up self-test failed: Module image integrity (ML-DSA-87 signature over the typed extent)
integrity status 3 (SlotInvalid)
integrity slot invalid: the slot is the unsigned template the build emits
verify key sha256:<hex>
sign this program with `oxicrypt-integrity-sign --sign`; every `cargo build` or `cargo run` undoes the signature
```

Sign it with the private half, and run the signed file itself, not `cargo run`:

```bash
oxicrypt-integrity-sign --sign --key ~/oxicrypt-keys/integrity-signing.key target/release/oxicrypt-embedded-example
./target/release/oxicrypt-embedded-example out
```

Now it prints the nine lines of [`examples/README.md`](../README.md) and exits 0. Sign last: every `cargo build` or `cargo run` puts the unsigned program back in `target/release`, even when there is nothing to rebuild. If the unsigned message comes back, sign again.

The program lists the self-tests the module runs when it starts, one group for each algorithm it can reach. Nothing checks that the list is complete. `oxicrypt-integrity` itself uses the first four algorithms, so those groups belong in every list:

```rust
    let groups: &[&[KatEntry]] = &[
        oxicrypt_sha::KATS,
        oxicrypt_hmac::KATS,
        oxicrypt_xof::KATS,
        oxicrypt_ml_dsa::KATS,
        oxicrypt_ml_kem::KATS,
        oxicrypt_drbg::KATS,
    ];
    let algorithms: Vec<KatEntry> = groups.concat();
    let started = initialize_with_tests(oxicrypt_integrity::KATS, &algorithms);
```

After that the algorithms are plain functions, and the keys are byte arrays that your program wipes. This one holds them in `oxicrypt_zeroize::Zeroizing`, whose `Drop` zeroes the value's final resting place. Moving a value can leave an unzeroed copy in a dead stack frame or a register, and these keys are returned by value and moved in. Start the module once, at the top of the program.

`embedded/run.sh [out-dir]` does all of this on Linux with a key pair it generates for the run and then removes. It signs a copy, so the program in `target/release` stays unsigned.
