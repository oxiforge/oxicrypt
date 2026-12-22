//! Why an object refuses its output call, and the module-state read of an
//! absorbing call.

use oxicrypt_module::{Error, State};

/// Why a hash object or a sponge refuses its output call.
#[derive(Clone, Copy)]
pub(crate) enum Refusal {
    /// The message passed the length bound, a call came out of order, or
    /// the object was already finalized in place.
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
    match oxicrypt_module::state() {
        State::SelfTest | State::Operational => Ok(()),
        current => Err(Refusal::State(current)),
    }
}

/// Puts the module in its error state for a hash form that has to return a
/// digest and holds a refused object.
pub(crate) fn fail_by_value_form() {
    oxicrypt_module::enter_error_state("hash message length bound");
}
