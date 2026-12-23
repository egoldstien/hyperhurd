//! The one error type of the crate.

use core::fmt;

/// Why a cabinet, or a compressed block inside one, was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The input is structurally wrong; the text names the field.
    Malformed(&'static str),
    /// The input is valid but uses a feature this crate does not implement (for example Quantum).
    Unsupported(&'static str),
    /// A [`crate::Limits`] value was exceeded; the text names which one.
    LimitExceeded(&'static str),
    /// A stored checksum did not match the computed one.
    Checksum,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(w) => write!(f, "malformed cabinet: {w}"),
            Self::Unsupported(w) => write!(f, "unsupported cabinet: {w}"),
            Self::LimitExceeded(w) => write!(f, "limit exceeded: {w}"),
            Self::Checksum => f.write_str("checksum mismatch"),
        }
    }
}

impl core::error::Error for Error {}
