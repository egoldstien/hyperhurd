//! Randomness comes from the caller: this crate has no random source.
//!
//! <!-- example: random trait -->
//! # Example
//!
//! Anything that can fill a buffer can be a source; this crate ships none. A real implementation wraps the operating
//! system's generator (`getrandom`, `/dev/urandom`, `BCryptGenRandom`) and reports its failure instead of returning a value
//! it would also return later.
//!
//! ```
//! use cryptokit::random::{Random, RandomError};
//!
//! /// A source that replays a fixed script: for tests, never for keys.
//! struct Script<'a>(&'a [u8]);
//!
//! impl Random for Script<'_> {
//!     fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
//!         if self.0.len() < out.len() {
//!             return Err(RandomError); // out of script: fail, do not repeat
//!         }
//!         let (now, later) = self.0.split_at(out.len());
//!         out.copy_from_slice(now);
//!         self.0 = later;
//!         Ok(())
//!     }
//! }
//!
//! let mut rng = Script(&[1, 2, 3, 4, 5]);
//! let mut a = [0u8; 2];
//! let mut b = [0u8; 3];
//! rng.fill(&mut a).unwrap();
//! rng.fill(&mut b).unwrap();
//! assert_eq!((a, b), ([1, 2], [3, 4, 5]));
//! assert!(rng.fill(&mut a).is_err());
//! ```

use core::fmt;

/// The random source failed. Carries no detail: the caller knows its own source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RandomError;

impl fmt::Display for RandomError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the random source failed")
    }
}

impl core::error::Error for RandomError {}

/// The one place randomness enters: cryptographically secure octets, supplied by the caller.
pub trait Random {
    /// Fills `out` completely with random octets, or reports that it could not. A source that fails must not fill
    /// `out` with a value it would also give later.
    ///
    /// # Errors
    ///
    /// [`RandomError`] when the source cannot deliver.
    fn fill(&mut self, out: &mut [u8]) -> core::result::Result<(), RandomError>;
}
