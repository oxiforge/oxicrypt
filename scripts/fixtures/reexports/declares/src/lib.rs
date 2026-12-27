//! The items of the fixture. The manifest beside it says which it lists.

pub mod named {
    /// Listed under the re-exporting crate, which covers it here too.
    pub fn listed_in_front() {}
    /// Listed under this crate alone, which does not cover the re-export.
    pub fn listed_in_declares() {}
    /// Listed nowhere: missing in both crates.
    pub fn listed_nowhere() {}
    /// Listed nowhere and not re-exported: missing here alone.
    pub fn not_reexported() {}
}

pub mod whole {
    /// Re-exported with its module.
    pub fn by_module() {}
}

pub mod starred {
    /// Re-exported by `*`.
    pub fn by_star() {}
}
