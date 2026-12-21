use core::fmt;

/// Why a header could not be read from the bytes given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The slice ends before a field the format requires.
    Truncated,
    /// A magic number or signature does not match.
    BadMagic,
    /// A field names a range outside the slice.
    OutOfRange,
    /// A format version the reader does not handle.
    Unsupported,
    /// The bytes break a rule of the format (an unknown token, an unbalanced tree, a bad alignment).
    Malformed,
    /// A depth or count cap was reached before the input ended.
    Limit,
    /// A part the format requires is absent.
    Missing,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::Truncated => "input ends before a required field",
            Error::BadMagic => "magic number does not match",
            Error::OutOfRange => "a field points outside the input",
            Error::Unsupported => "a format version this reader does not handle",
            Error::Malformed => "the bytes break a rule of the format",
            Error::Limit => "a depth or count cap was reached",
            Error::Missing => "a part the format requires is absent",
        })
    }
}

impl core::error::Error for Error {}
