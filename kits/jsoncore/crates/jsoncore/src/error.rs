//! Errors. `Display` never echoes input bytes.

use std::fmt;

/// Which limit was exceeded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitKind {
    /// `Limits::max_input_bytes`
    Input,
    /// `Limits::max_depth`
    Depth,
    /// `Limits::max_string_bytes`
    String,
    /// `Limits::max_array_len`
    ArrayLen,
    /// `Limits::max_object_len`
    ObjectLen,
    /// `Limits::max_nodes`
    Nodes,
    /// `Limits::max_number_len`
    NumberLen,
}

/// What went wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    /// Input ended inside a value.
    UnexpectedEnd,
    /// A byte that the grammar does not allow here.
    UnexpectedByte,
    /// Non-`ws` content after the value.
    TrailingContent,
    /// Invalid UTF-8.
    InvalidUtf8,
    /// A UTF-8 byte order mark.
    ByteOrderMark,
    /// An unknown or malformed escape.
    BadEscape,
    /// A raw control character in a string.
    ControlCharacter,
    /// A lone, reversed or unmatched surrogate escape.
    BadSurrogate,
    /// A malformed number.
    BadNumber,
    /// An integer outside `i64` and `u64`.
    IntegerRange,
    /// A float that overflows to infinity.
    FloatRange,
    /// A repeated member name.
    DuplicateKey,
    /// A limit was exceeded.
    Limit(LimitKind),
    /// The encoder was given NaN or an infinity.
    NonFinite,
}

/// A parse or encode error with its position (byte offset, 1-based line and column; zeros for the encoder).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    /// The kind.
    pub kind: ErrorKind,
    /// Byte offset into the input.
    pub offset: usize,
    /// 1-based line.
    pub line: usize,
    /// 1-based column in bytes.
    pub column: usize,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:?} at byte {} (line {}, column {})",
            self.kind, self.offset, self.line, self.column
        )
    }
}

impl std::error::Error for Error {}
