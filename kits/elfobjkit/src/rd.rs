//! Bounds-checked reads shared by the structure readers. Nothing here panics: every access goes through `get`.

use crate::error::Error;
use crate::ident::Data;

/// Reads fixed offsets of one structure in the file's byte order.
pub(crate) struct Rd<'a> {
    pub(crate) b: &'a [u8],
    pub(crate) data: Data,
}

impl Rd<'_> {
    fn arr<const N: usize>(&self, off: usize) -> Result<[u8; N], Error> {
        off.checked_add(N)
            .and_then(|end| self.b.get(off..end))
            .and_then(|s| <[u8; N]>::try_from(s).ok())
            .ok_or(Error::Truncated {
                need: (off as u64).saturating_add(N as u64),
                have: self.b.len() as u64,
            })
    }

    pub(crate) fn u16(&self, off: usize) -> Result<u16, Error> {
        let a = self.arr::<2>(off)?;
        Ok(match self.data {
            Data::Lsb => u16::from_le_bytes(a),
            Data::Msb => u16::from_be_bytes(a),
        })
    }

    pub(crate) fn u32(&self, off: usize) -> Result<u32, Error> {
        let a = self.arr::<4>(off)?;
        Ok(match self.data {
            Data::Lsb => u32::from_le_bytes(a),
            Data::Msb => u32::from_be_bytes(a),
        })
    }

    pub(crate) fn u64(&self, off: usize) -> Result<u64, Error> {
        let a = self.arr::<8>(off)?;
        Ok(match self.data {
            Data::Lsb => u64::from_le_bytes(a),
            Data::Msb => u64::from_be_bytes(a),
        })
    }
}

/// Checks `offset + entsize * count` against the buffer length with checked `u64` arithmetic.
pub(crate) fn check_table(
    what: &'static str,
    offset: u64,
    entsize: u64,
    count: u64,
    file_len: usize,
) -> Result<(), Error> {
    let file_len = file_len as u64;
    let total = entsize.checked_mul(count);
    let end = total.and_then(|t| offset.checked_add(t));
    match end {
        Some(end) if end <= file_len => Ok(()),
        _ => Err(Error::OutOfBounds {
            what,
            offset,
            len: total.unwrap_or(u64::MAX),
            file_len,
        }),
    }
}

/// The bytes `offset .. offset + len`, or an error when they leave `bytes` or the arithmetic overflows.
pub(crate) fn range<'a>(
    what: &'static str,
    bytes: &'a [u8],
    offset: u64,
    len: u64,
) -> Result<&'a [u8], Error> {
    check_table(what, offset, len, 1, bytes.len())?;
    // `check_table` proved offset + len <= bytes.len(), so both conversions succeed.
    let start = usize::try_from(offset).map_err(|_| oob(what, offset, len, bytes.len()))?;
    let end = usize::try_from(offset + len).map_err(|_| oob(what, offset, len, bytes.len()))?;
    bytes
        .get(start..end)
        .ok_or_else(|| oob(what, offset, len, bytes.len()))
}

fn oob(what: &'static str, offset: u64, len: u64, file_len: usize) -> Error {
    Error::OutOfBounds {
        what,
        offset,
        len,
        file_len: file_len as u64,
    }
}
