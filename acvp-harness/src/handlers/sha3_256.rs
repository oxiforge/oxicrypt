//! SHA3-256 AFT + MCT + LDT handler.
//!
//! Targets ACVP `algorithm = "SHA3-256"`, `revision = "2.0"`, through
//! the group driver of [`super::sha3`].

use crate::dispatch::{AlgorithmHandler, DispatchError};
use crate::json::JsonValue;

/// SHA3-256 ACVP handler.
pub struct Sha3_256Handler;

impl AlgorithmHandler for Sha3_256Handler {
    fn algorithm(&self) -> &'static str {
        "SHA3-256"
    }

    fn revision(&self) -> &'static str {
        "2.0"
    }

    fn acvp_capabilities(&self) -> Option<JsonValue> {
        Some(super::caps::sha3_capability("SHA3-256", 256))
    }

    fn handle_group(&self, group: &JsonValue) -> Result<JsonValue, DispatchError> {
        super::sha3::handle_hash_group(
            group,
            |msg| {
                oxicrypt_sha::sha3::sha3_256(msg)
                    .map(|d| d.to_vec())
                    .map_err(|_| DispatchError::Crypto("oxicrypt_sha::sha3::sha3_256 returned Err"))
            },
            oxicrypt_sha::sha3::Sha3_256::new_internal,
        )
    }
}
