//! The error type shared by every reader.

use core::fmt;

/// Why an image, or a part of one, was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A range the structure needs lies outside the buffer, or its arithmetic overflows.
    Truncated,
    /// The bytes break a rule of the format (the string names the rule).
    Invalid(&'static str),
    /// The bytes are well formed but of a kind this crate does not read.
    Unsupported(&'static str),
    /// A count or size exceeds a cap in [`crate::Limits`].
    Limit(&'static str),
}

/// `Result` with this crate's [`Error`].
pub type Result<T> = core::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("range outside the image"),
            Self::Invalid(why) => write!(f, "invalid: {why}"),
            Self::Unsupported(what) => write!(f, "unsupported: {what}"),
            Self::Limit(what) => write!(f, "limit exceeded: {what}"),
        }
    }
}

impl core::error::Error for Error {}
