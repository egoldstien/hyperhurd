//! The error type shared by every reader in the crate.

use core::fmt;

/// Why a buffer was refused. No variant carries data from the input, so an error never allocates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The buffer ends before a structure it announces does.
    Truncated,
    /// `SignatureListSize` is smaller than the 28-byte list header.
    BadListSize,
    /// `SignatureHeaderSize` does not fit inside the list.
    BadHeaderSize,
    /// `SignatureSize` is below 16, does not divide the signature area, or differs from the size the
    /// list's known type fixes.
    BadSignatureSize,
    /// A known signature type carries a non-zero `SignatureHeaderSize`; the specification says it
    /// shall always be 0.
    UnexpectedHeader,
    /// A field holds a value the specification forbids; the text says which rule.
    Invalid(&'static str),
    /// The input is valid but uses a feature this crate refuses to read; the text says which.
    Unsupported(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Truncated => "buffer ends inside a structure",
            Self::BadListSize => "SignatureListSize is smaller than the list header",
            Self::BadHeaderSize => "SignatureHeaderSize does not fit in the list",
            Self::BadSignatureSize => "SignatureSize is invalid for this list",
            Self::UnexpectedHeader => "a known signature type has a non-empty header",
            Self::Invalid(why) | Self::Unsupported(why) => why,
        })
    }
}

impl core::error::Error for Error {}
