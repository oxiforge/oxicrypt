//! Why an object refuses its output call, and the two checks of an
//! absorbing call: the module state and the message length.

use oxicrypt_module::{Error, State};

/// Why a hash object or a sponge refuses its output call.
#[derive(Clone, Copy)]
pub(crate) enum Refusal {
    /// The message passed the length bound, a call came out of order or with
    /// slices of unequal length, or the object was finalized or refused in
    /// place.
    Input,
    /// An absorbing call found the module in this state.
    State(State),
}

impl Refusal {
    /// The error the output call returns.
    pub(crate) const fn error(self) -> Error {
        match self {
            Self::Input => Error::InvalidInput,
            Self::State(current) => Error::NotOperational { current },
        }
    }
}

/// The state read of an absorbing call. It admits `SelfTest` on every
/// thread, because a self-test may lend its work to other threads.
pub(crate) fn admit_absorb() -> Result<(), Refusal> {
    #[cfg(any(test, feature = "fault-injection"))]
    crate::seam::count_admission();
    match oxicrypt_module::state() {
        State::SelfTest | State::Operational => Ok(()),
        current => Err(Refusal::State(current)),
    }
}

/// The length in bytes of a message of `total` bytes after `added` more,
/// refused when it passes `max`.
pub(crate) fn extended_len(total: u64, added: usize, max: u64) -> Result<u64, Refusal> {
    match total.checked_add(added as u64) {
        Some(sum) if sum <= max => Ok(sum),
        _ => Err(Refusal::Input),
    }
}

/// Puts the module in its error state for a hash form that has to return a
/// digest and holds a refused object.
pub(crate) fn fail_by_value_form() {
    oxicrypt_module::enter_error_state("hash message length bound");
}
