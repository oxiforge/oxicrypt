//! A process-aware spin cell.

use core::cell::UnsafeCell;
use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

#[cfg(any(test, feature = "fault-injection"))]
use core::sync::atomic::AtomicU8;

#[cfg(test)]
use core::sync::atomic::AtomicU32;

use crate::process::process_id;

/// The bit the recorded process id carries while a thread resets the
/// cell, combined with the id of that thread's process. Process ids are
/// below it, so a marked value never equals an id, and the low bits say
/// which process the reset belongs to.
pub(crate) const RESET_MARK: u64 = 1 << 63;

/// The number of spin iterations [`SpinCell::lock`] makes before it
/// returns [`Busy`].
const SPIN_BOUND: u32 = 1 << 24;

/// [`SpinCell::lock`] spun for its whole bound without taking the cell.
///
/// The caller retries after a pause.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Busy;

/// A process-global cell holding an `Option<T>` behind a spin lock,
/// rebuilt when a different process uses it.
///
/// [`SpinCell::lock`] takes the lock with `Acquire` ordering and the
/// guard releases it with `Release` ordering when dropped. `lock` spins
/// with [`core::hint::spin_loop`] for at most 2^24 iterations and then
/// returns [`Busy`]; that is an iteration bound, not a time, and `lock`
/// never blocks indefinitely. `Busy` means retry after a pause.
///
/// # Fork handling
///
/// The cell records the id of the process that last used it, starting
/// from `0` at [`SpinCell::new`]. When `lock` reads a recorded id that is
/// not [`process_id`], one thread resets the cell: it marks the record
/// with its own process id and the top bit set, overwrites the whole
/// storage of the contents with zeros without running their destructors,
/// since they belong to another process's memory image, leaves the cell
/// empty, clears the lock and records the current id.
/// Any other thread of the process that calls `lock` reads the mark and
/// waits for the current id before it contends for the lock, so no thread
/// of the process takes the cell while it is reset. A guard the forking
/// thread held is copied into the child, which must neither use nor drop
/// that copy.
///
/// On Unix-like targets and Windows, the first `lock` of a new cell takes
/// the same path from `0`, with nothing to discard. On any other target
/// [`process_id`] is always `0`, so no reset ever runs.
///
/// A process forked while one of its parent's threads was resetting the
/// cell inherits a mark that names the parent. No thread of the child
/// will finish that reset, so `lock` treats a mark naming another process
/// as a stale reset and resets the cell again for the current process.
///
/// A descendant that reuses a parent's process id after the parent exited
/// is not detected by this check.
pub struct SpinCell<T> {
    value: UnsafeCell<Option<T>>,
    locked: AtomicBool,
    pid: AtomicU64,
    bound: u32,
    /// The number of resets this cell has made.
    #[cfg(test)]
    pub(crate) resets: AtomicU32,
    /// Set for the duration of a reset.
    #[cfg(test)]
    pub(crate) in_reset: AtomicBool,
    /// What the last reset found in the storage after its zeros and before
    /// it marked the cell empty: [`RESET_NONE`], [`RESET_ZERO`] or
    /// [`RESET_NONZERO`].
    #[cfg(any(test, feature = "fault-injection"))]
    reset_zero: AtomicU8,
}

/// No reset has run.
#[cfg(any(test, feature = "fault-injection"))]
const RESET_NONE: u8 = 0;
/// The last reset found every byte of the storage zero.
#[cfg(any(test, feature = "fault-injection"))]
const RESET_ZERO: u8 = 1;
/// The last reset found a byte of the storage not zero.
#[cfg(any(test, feature = "fault-injection"))]
const RESET_NONZERO: u8 = 2;

// SAFETY: the contents are reached through a `SpinGuard`, and the lock
// admits one guard at a time, or by the one thread that resets the cell,
// while no other thread of its process can take a guard. Sharing the cell
// between threads therefore moves `T` between threads but never shares
// it; `T: Send` suffices.
unsafe impl<T: Send> Sync for SpinCell<T> {}

/// Exclusive access to the contents of a [`SpinCell`]. Dropping it
/// releases the lock.
pub struct SpinGuard<'a, T> {
    cell: &'a SpinCell<T>,
    // The guard hands out `&mut Option<T>`, so it is `Send` or `Sync`
    // only when `&mut T` is.
    _contents: PhantomData<&'a mut T>,
}

impl<T> SpinCell<T> {
    /// The empty contents a reset writes. It is a constant so that the
    /// compiler can copy a fixed image rather than a stack temporary of
    /// unspecified bytes; the language does not guarantee that it does.
    const EMPTY: Option<T> = None;

    /// Creates an empty, unlocked cell with no recorded process.
    // A process-global cell is built in a `static`, which needs `const
    // fn new`; a `Default` implementation would add nothing usable there.
    #[allow(clippy::new_without_default)]
    #[must_use]
    pub const fn new() -> Self {
        Self::bounded(SPIN_BOUND)
    }

    /// Creates an empty, unlocked cell whose [`SpinCell::lock`] spins for
    /// at most `bound` iterations, so a test can reach [`Busy`] quickly.
    #[cfg(any(test, feature = "fault-injection"))]
    #[must_use]
    pub const fn with_bound(bound: u32) -> Self {
        Self::bounded(bound)
    }

    const fn bounded(bound: u32) -> Self {
        Self {
            value: UnsafeCell::new(None),
            locked: AtomicBool::new(false),
            pid: AtomicU64::new(0),
            bound,
            #[cfg(test)]
            resets: AtomicU32::new(0),
            #[cfg(test)]
            in_reset: AtomicBool::new(false),
            #[cfg(any(test, feature = "fault-injection"))]
            reset_zero: AtomicU8::new(RESET_NONE),
        }
    }

    /// Whether the last reset found every byte of the storage zero after
    /// overwriting it and before marking the cell empty, or `None` when no
    /// reset has run.
    #[cfg(any(test, feature = "fault-injection"))]
    #[must_use]
    pub fn last_reset_was_zero(&self) -> Option<bool> {
        match self.reset_zero.load(Ordering::SeqCst) {
            RESET_ZERO => Some(true),
            RESET_NONZERO => Some(false),
            _ => None,
        }
    }

    /// Takes the lock, first resetting the cell if a different process
    /// used it last.
    ///
    /// # Errors
    ///
    /// [`Busy`] when the bound passed without the cell becoming
    /// available. Waiting for another thread's reset counts toward the
    /// same bound.
    pub fn lock(&self) -> Result<SpinGuard<'_, T>, Busy> {
        let current = process_id();
        let marked = RESET_MARK | current;
        let mut spins: u32 = 0;
        loop {
            let recorded = self.pid.load(Ordering::Acquire);
            if recorded == current {
                break;
            }
            // Any other value is another process's id, 0, or a reset mark
            // naming another process, whose resetting thread does not exist
            // here. Only a mark naming this process is a reset in progress.
            if recorded != marked
                && self
                    .pid
                    .compare_exchange(recorded, marked, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
            {
                self.reset();
                self.pid.store(current, Ordering::Release);
                break;
            }
            spins = self.spin(spins)?;
        }
        loop {
            if self
                .locked
                .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return Ok(SpinGuard {
                    cell: self,
                    _contents: PhantomData,
                });
            }
            spins = self.spin(spins)?;
        }
    }

    /// Overwrites another process's contents with zeros, leaves the cell
    /// empty and clears its lock.
    fn reset(&self) {
        #[cfg(test)]
        self.in_reset.store(true, Ordering::SeqCst);
        let slot = self.value.get();
        let bytes = slot.cast::<u8>();
        for offset in 0..core::mem::size_of::<Option<T>>() {
            // SAFETY: the calling thread swapped the recorded id to
            // `RESET_MARK` combined with the current id. Any other thread of
            // this process that calls `lock` reads that mark and takes no
            // guard until the current id is stored, and no thread of this
            // process has taken a guard, because a guard is taken only once
            // the current id is recorded. A guard copied from the parent by
            // a fork must not be used in the child. So no other thread
            // touches the contents, and `offset` is within the cell's
            // storage.
            unsafe { core::ptr::write_volatile(bytes.add(offset), 0) };
        }
        #[cfg(any(test, feature = "fault-injection"))]
        {
            let zero = (0..core::mem::size_of::<Option<T>>()).all(|offset| {
                // SAFETY: as above, no other thread touches the contents,
                // and `offset` is within the cell's storage.
                unsafe { core::ptr::read_volatile(bytes.add(offset)) == 0 }
            });
            let seen = if zero { RESET_ZERO } else { RESET_NONZERO };
            self.reset_zero.store(seen, Ordering::SeqCst);
        }
        // The contents belong to another process's memory image, so no
        // destructor of theirs runs here: it could free or wipe memory this
        // process does not own. Writing `EMPTY` does not drop the zeroed
        // bytes. The zeros are volatile writes because the bytes outside
        // `None`'s representation may be left unwritten by this write;
        // unproven: no test reads those bytes after it.
        // SAFETY: as above, no other thread touches the contents, and `slot`
        // is valid and aligned for an `Option<T>`.
        unsafe { slot.write(Self::EMPTY) };
        self.locked.store(false, Ordering::Release);
        #[cfg(test)]
        {
            // Widens the reset so an overlapping guard would be seen.
            for _ in 0..64 {
                core::hint::spin_loop();
            }
            self.resets.fetch_add(1, Ordering::SeqCst);
            self.in_reset.store(false, Ordering::SeqCst);
        }
    }

    /// Sets the recorded process id, as a reset or a use in another
    /// process would have left it.
    #[cfg(test)]
    pub(crate) fn set_recorded_pid(&self, pid: u64) {
        self.pid.store(pid, Ordering::SeqCst);
    }

    /// Counts one spin, or returns [`Busy`] once the bound is reached.
    fn spin(&self, spins: u32) -> Result<u32, Busy> {
        if spins >= self.bound {
            return Err(Busy);
        }
        core::hint::spin_loop();
        Ok(spins.saturating_add(1))
    }
}

impl<T> Deref for SpinGuard<'_, T> {
    type Target = Option<T>;

    fn deref(&self) -> &Option<T> {
        // SAFETY: the guard holds the lock, so no other reference to the
        // contents exists for the guard's lifetime.
        unsafe { &*self.cell.value.get() }
    }
}

impl<T> DerefMut for SpinGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut Option<T> {
        // SAFETY: the guard holds the lock, and `&mut self` makes this the
        // only reference reached through it.
        unsafe { &mut *self.cell.value.get() }
    }
}

impl<T> Drop for SpinGuard<'_, T> {
    fn drop(&mut self) {
        self.cell.locked.store(false, Ordering::Release);
    }
}
