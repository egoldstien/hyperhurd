//! Little-endian field readers over a byte slice (`docs/sources.md` S1: every FAT structure is little-endian).
//!
//! Each reader checks the range, so a short buffer is an error, never a panic.

use crate::Error;

/// Read one byte at `off`.
///
/// # Errors
///
/// [`Error::Truncated`] when `off` is outside `buf`.
pub fn u8_at(buf: &[u8], off: usize) -> Result<u8, Error> {
    buf.get(off).copied().ok_or(Error::Truncated)
}

/// Read a little-endian `u16` at `off`.
///
/// # Errors
///
/// [`Error::Truncated`] when the two bytes are not inside `buf`.
pub fn u16_at(buf: &[u8], off: usize) -> Result<u16, Error> {
    let end = off.checked_add(2).ok_or(Error::Truncated)?;
    let b = buf.get(off..end).ok_or(Error::Truncated)?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

/// Read a little-endian `u32` at `off`.
///
/// # Errors
///
/// [`Error::Truncated`] when the four bytes are not inside `buf`.
pub fn u32_at(buf: &[u8], off: usize) -> Result<u32, Error> {
    let end = off.checked_add(4).ok_or(Error::Truncated)?;
    let b = buf.get(off..end).ok_or(Error::Truncated)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}
