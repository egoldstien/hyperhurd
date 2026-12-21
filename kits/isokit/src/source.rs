//! The caller-supplied byte source: the only way bytes enter the crate.

use crate::Error;

/// Random-access, read-only bytes of one image. Reads are exact: the whole buffer is filled or an error
/// is returned.
pub trait ByteSource {
    /// The length of the image in bytes.
    fn len(&self) -> u64;

    /// Whether the image is empty.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Fill `buf` with the bytes starting at `offset`.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when `offset + buf.len()` is past [`len`](Self::len) or overflows;
    /// [`Error::Source`] when the source holds the bytes but cannot deliver them.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), Error>;
}

/// A byte slice is a source, which is how an in-memory image is passed: `&image[..]`.
///
/// ```
/// use isokit::{ByteSource, Error};
///
/// let bytes = [1u8, 2, 3, 4];
/// let source: &[u8] = &bytes;
/// let mut buf = [0u8; 2];
/// source.read_at(1, &mut buf).unwrap();
/// assert_eq!(buf, [2, 3]);
/// assert_eq!(source.read_at(3, &mut buf), Err(Error::Truncated));
/// ```
impl ByteSource for [u8] {
    fn len(&self) -> u64 {
        self.len() as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), Error> {
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or(Error::Truncated)?;
        if end > ByteSource::len(self) {
            return Err(Error::Truncated);
        }
        let start = usize::try_from(offset).map_err(|_| Error::Truncated)?;
        let end = usize::try_from(end).map_err(|_| Error::Truncated)?;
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
