# oxicrypt-slh-dsa

SLH-DSA (FIPS 205) — stateless hash-based digital signature

Part of [oxicrypt](https://github.com/oxiforge/oxicrypt) — a cryptographic module targeting
FIPS 140-3 Level 1, written entirely in Rust. No C, and no FFI into legacy
cryptographic libraries.

## Documentation

**[API documentation on docs.rs](https://docs.rs/oxicrypt-slh-dsa)** — every public item,
with the standard each one implements.

## Installing

```sh
cargo add oxicrypt-slh-dsa
```

New to oxicrypt? Start with
[`oxicrypt-module`](https://crates.io/crates/oxicrypt-module) — it defines the
cryptographic boundary and runs the power-up self-tests.

## Key generation

Each parameter set's `keygen` is FIPS 205 §10.1 Algorithm 21. It takes a module
DRBG of at least `8n` bits of security strength, draws `SK.seed`, `SK.prf` and
`PK.seed` from it, and runs a pairwise consistency test on the pair before
returning it:

```rust
use oxicrypt_drbg::HmacDrbgSha256;
use oxicrypt_slh_dsa::slh_dsa_sha2_128s::{keygen, sign, verify};

let mut drbg = HmacDrbgSha256::new();
drbg.instantiate_from_module(b"")?;
let (pk, sk) = keygen(&mut drbg)?;
let sig = sign(&sk, b"message", b"")?;
verify(&pk, b"message", b"", &sig)?;
```

`keygen_from_seed`, which takes the three seeds from the caller, is deprecated
and is not the approved key generation service. `keygen_internal` and
`sign_internal` exist only with the default-off `testing-interfaces` feature,
for algorithm testing. The `fault-injection` feature, also default off, compiles
the test seam for the pairwise consistency failure path. No shipped build
enables either.

## Validation status

oxicrypt holds **no NIST certificate**. Its algorithms are graded on NIST's ACVP
*demonstration* server — the real protocol against NIST's own vectors, but not a
route to a CAVP certificate, which is open only to accredited laboratories. Module
validation (CMVP) has not been submitted. The full position, including what that
does and does not entitle you to claim, is in the
[validation status](https://github.com/oxiforge/oxicrypt#validation-status) section.

## Licence

Apache-2.0 OR MIT, at your option. The licences grant rights in the code, not in
the oxicrypt™ name.
