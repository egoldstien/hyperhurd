//! Fault injection for the tests of the `sign-verify` check (test builds only): a signing routine that finds the flag
//! armed corrupts its own output once, so the test can see the check refuse the signature. The flag is per thread.

extern crate std;

use core::cell::Cell;

std::thread_local! {
    static ARMED: Cell<bool> = const { Cell::new(false) };
    static SKIP: Cell<bool> = const { Cell::new(false) };
}

/// Whether the current thread asked for the `sign-verify` check to be skipped (the wipe and trace tests measure the
/// signing core alone).
pub(crate) fn check_skipped() -> bool {
    SKIP.get()
}

/// Runs `f` with the `sign-verify` check skipped.
pub(crate) fn without_check<R>(f: impl FnOnce() -> R) -> R {
    SKIP.set(true);
    let _guard = Unskip;
    f()
}

struct Unskip;

impl Drop for Unskip {
    fn drop(&mut self) {
        SKIP.set(false);
    }
}

/// Whether the current thread asked for a fault.
pub(crate) fn armed() -> bool {
    ARMED.get()
}

struct Disarm;

impl Drop for Disarm {
    fn drop(&mut self) {
        ARMED.set(false);
    }
}

/// Runs `f` with the fault armed; disarmed afterwards, also on a panic.
pub(crate) fn inject<R>(f: impl FnOnce() -> R) -> R {
    ARMED.set(true);
    let _guard = Disarm;
    f()
}
