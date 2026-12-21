//! Checked little-endian reads from a byte slice. Every read is range-checked; none panics.

use crate::error::{Error, Result};

/// The `len` bytes at `offset`, or [`Error::Truncated`] when the range overflows or leaves `buf`.
///
/// # Errors
/// [`Error::Truncated`] as above.
pub fn slice(buf: &[u8], offset: u64, len: u64) -> Result<&[u8]> {
    let end = offset.checked_add(len).ok_or(Error::Truncated)?;
    if end > buf.len() as u64 {
        return Err(Error::Truncated);
    }
    // Both bounds are at most `buf.len()`, so they fit a usize.
    #[allow(clippy::cast_possible_truncation)]
    Ok(&buf[offset as usize..end as usize])
}

/// A little-endian `u16` at `offset`.
///
/// # Errors
/// [`Error::Truncated`] when the two bytes are not inside `buf`.
pub fn u16_at(buf: &[u8], offset: u64) -> Result<u16> {
    let b = slice(buf, offset, 2)?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

/// A little-endian `u32` at `offset`.
///
/// # Errors
/// [`Error::Truncated`] when the four bytes are not inside `buf`.
pub fn u32_at(buf: &[u8], offset: u64) -> Result<u32> {
    let b = slice(buf, offset, 4)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// A little-endian `u64` at `offset`.
///
/// # Errors
/// [`Error::Truncated`] when the eight bytes are not inside `buf`.
pub fn u64_at(buf: &[u8], offset: u64) -> Result<u64> {
    let b = slice(buf, offset, 8)?;
    Ok(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_are_little_endian_and_checked() {
        let b = [1, 2, 3, 4, 5, 6, 7, 8];
        assert_eq!(u16_at(&b, 0), Ok(0x0201));
        assert_eq!(u32_at(&b, 4), Ok(0x0807_0605));
        assert_eq!(u64_at(&b, 0), Ok(0x0807_0605_0403_0201));
        assert_eq!(u32_at(&b, 5), Err(Error::Truncated));
        assert_eq!(slice(&b, u64::MAX, 2), Err(Error::Truncated));
        assert_eq!(slice(&b, 8, 0), Ok(&b[8..8]));
    }
}
