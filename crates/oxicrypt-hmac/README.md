# oxicrypt-hmac

HMAC for all approved SHA variants per FIPS 198-1

Part of [oxicrypt](https://github.com/oxiforge/oxicrypt) — a cryptographic module targeting
FIPS 140-3 Level 1, written entirely in Rust. No C, and no FFI into legacy
cryptographic libraries.

## Documentation

**[API documentation on docs.rs](https://docs.rs/oxicrypt-hmac)** — every public item,
with the standard each one implements.

## Installing

```sh
cargo add oxicrypt-hmac
```

New to oxicrypt? Start with
[`oxicrypt-module`](https://crates.io/crates/oxicrypt-module) — it defines the
cryptographic boundary and runs the power-up self-tests.

## Checking a received MAC

`verify` computes the MAC, compares it with the one received and does not
return it. It takes the whole MAC only.

```rust
use oxicrypt_hmac::{HmacSha256, MacError};

fn authentic(message: &[u8], received: &[u8; 32]) -> Result<bool, MacError> {
    let mut mac = HmacSha256::new(b"a key of at least fourteen bytes")?;
    mac.update(message);
    match mac.verify(received) {
        Ok(()) => Ok(true),
        Err(MacError::Mismatch) => Ok(false),
        Err(refused) => Err(refused),
    }
}
```

`finalize_into` makes a MAC.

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
