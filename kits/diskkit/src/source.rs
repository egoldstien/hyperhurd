//! The caller-supplied byte source and windows of it (`core.source`, `core.slice`, `core.hostile`; PLAN.md owner
//! decision 1: `ByteSource` lives here).
//!
//! The crate never opens a file. A caller implements [`ByteSource`] over whatever holds the bytes and a reader asks for
//! exactly the ranges it needs. Reads are exact: the whole caller buffer is filled or an error is returned, and a read
//! is never longer than the buffer the caller passed, so nothing a source reports sizes an allocation. The trait has the
//! same shape as the `vhdkit` one (`len`, `is_empty`, `read_at`), so an adapter is a thin forwarding impl.

use crate::part::ByteRange;
use core::fmt;

/// Why a read, or the construction of a window, failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The range `offset..offset + len` is not inside the source, or its end does not fit in 64 bits.
    OutOfRange {
        /// First byte requested.
        offset: u64,
        /// Number of bytes requested.
        len: u64,
    },
    /// The source holds the bytes but could not deliver them.
    Source,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutOfRange { offset, len } => {
                write!(f, "range of {len} bytes at offset {offset} is out of range")
            }
            Self::Source => f.write_str("the byte source failed to deliver the bytes"),
        }
    }
}

impl core::error::Error for Error {}

/// Random-access, read-only bytes.
pub trait ByteSource {
    /// The length of the source in bytes.
    fn len(&self) -> u64;

    /// Whether the source is empty.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Fill `buf` with the bytes starting at `offset`.
    ///
    /// # Errors
    /// [`Error::OutOfRange`] when `offset + buf.len()` is past [`len`](Self::len) or overflows; [`Error::Source`] when
    /// the source cannot deliver bytes it holds.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), Error>;
}

impl ByteSource for [u8] {
    fn len(&self) -> u64 {
        self.len() as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), Error> {
        let want = buf.len() as u64;
        let out = Error::OutOfRange { offset, len: want };
        let end = offset.checked_add(want).ok_or(out)?;
        if end > ByteSource::len(self) {
            return Err(out);
        }
        // `end <= self.len()`, so both fit in `usize`.
        let start = usize::try_from(offset).map_err(|_| out)?;
        let end = usize::try_from(end).map_err(|_| out)?;
        buf.copy_from_slice(&self[start..end]);
        Ok(())
    }
}

impl<T: ByteSource + ?Sized> ByteSource for &T {
    fn len(&self) -> u64 {
        (**self).len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), Error> {
        (**self).read_at(offset, buf)
    }
}

/// A window of another source: `len` bytes starting at `offset` of the parent. Reads are bounds-checked against the
/// window, so no read reaches outside it. A slice is itself a [`ByteSource`], so windows nest.
#[derive(Clone, Copy, Debug)]
pub struct Slice<S: ByteSource> {
    parent: S,
    offset: u64,
    len: u64,
}

impl<S: ByteSource> Slice<S> {
    /// The window `offset..offset + len` of `parent`. A window ending exactly at the parent's end fits; an empty window
    /// must still start at or before the parent's end.
    ///
    /// # Errors
    /// [`Error::OutOfRange`] when `offset + len` overflows or exceeds the parent's length.
    pub fn new(parent: S, offset: u64, len: u64) -> Result<Self, Error> {
        let out = Error::OutOfRange { offset, len };
        let end = offset.checked_add(len).ok_or(out)?;
        if end > parent.len() {
            return Err(out);
        }
        Ok(Self {
            parent,
            offset,
            len,
        })
    }

    /// The window covering a [`ByteRange`] (a partition, for instance) of `parent`.
    ///
    /// # Errors
    /// As [`Slice::new`].
    pub fn from_range(parent: S, range: ByteRange) -> Result<Self, Error> {
        Self::new(parent, range.offset, range.len)
    }

    /// First byte of the window in the parent.
    #[must_use]
    pub const fn offset(&self) -> u64 {
        self.offset
    }

    /// Give back the parent source.
    #[must_use]
    pub fn into_inner(self) -> S {
        self.parent
    }
}

impl<S: ByteSource> ByteSource for Slice<S> {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), Error> {
        let want = buf.len() as u64;
        let out = Error::OutOfRange { offset, len: want };
        let end = offset.checked_add(want).ok_or(out)?;
        if end > self.len {
            return Err(out);
        }
        // `offset <= end <= self.len` and `self.offset + self.len` was checked at construction, so this cannot wrap.
        let abs = self.offset.checked_add(offset).ok_or(out)?;
        self.parent.read_at(abs, buf)
    }
}
