//! Best-effort wiping of secret octets, and a byte buffer that wipes itself.
//!
//! **This is best effort, not a guarantee.** The wipe is a fill with zero followed by
//! [`core::hint::black_box`] and a compiler fence so the optimiser has no licence to treat the stores as dead.
//! Safe Rust cannot promise more: a copy the compiler made earlier (a register spill, a moved value, a `Vec`
//! that reallocated while growing) is not reached, and neither is memory the operating system swapped out. The
//! caller's own copy of PEM text (a `String`) is not covered either. No test can observe the wipe from safe
//! code, so the wipe is not mutation-tested; see `docs/notes/secrets.md`.

use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{Ordering, compiler_fence};

/// Overwrite `buf` with zeros, best effort (see the module documentation).
pub fn zeroize(buf: &mut [u8]) {
    buf.fill(0);
    core::hint::black_box(&mut *buf);
    compiler_fence(Ordering::SeqCst);
}

/// Overwrite the whole allocation of `v` (its spare capacity too) with zeros, then empty it, best effort.
pub fn zeroize_vec(v: &mut Vec<u8>) {
    let cap = v.capacity();
    v.resize(cap, 0);
    zeroize(v.as_mut_slice());
    v.clear();
}

/// Secret octets: wiped when dropped, and `Debug` shows only the length.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Secret(Vec<u8>);

impl Secret {
    /// Take ownership of `bytes`.
    #[must_use]
    pub const fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// The octets. The name is a reminder that the caller now holds a view of a secret.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    /// Number of octets.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// True when there are no octets.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        zeroize_vec(&mut self.0);
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Secret(<{} octets>)", self.0.len())
    }
}
