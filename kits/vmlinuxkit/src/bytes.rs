use crate::Error;

/// Byte order of a multi-byte field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Endian {
    /// Least significant byte first.
    Little,
    /// Most significant byte first.
    Big,
}

pub(crate) fn slice(d: &[u8], off: usize, len: usize) -> Result<&[u8], Error> {
    let end = off.checked_add(len).ok_or(Error::Truncated)?;
    d.get(off..end).ok_or(Error::Truncated)
}

fn array<const N: usize>(d: &[u8], off: usize) -> Result<[u8; N], Error> {
    slice(d, off, N)?.try_into().map_err(|_| Error::Truncated)
}

pub(crate) fn u8_at(d: &[u8], off: usize) -> Result<u8, Error> {
    d.get(off).copied().ok_or(Error::Truncated)
}

pub(crate) fn u16_le(d: &[u8], off: usize) -> Result<u16, Error> {
    array(d, off).map(u16::from_le_bytes)
}

pub(crate) fn u32_le(d: &[u8], off: usize) -> Result<u32, Error> {
    array(d, off).map(u32::from_le_bytes)
}

pub(crate) fn u64_le(d: &[u8], off: usize) -> Result<u64, Error> {
    array(d, off).map(u64::from_le_bytes)
}

pub(crate) fn u16_e(d: &[u8], off: usize, e: Endian) -> Result<u16, Error> {
    let b = array(d, off)?;
    Ok(match e {
        Endian::Little => u16::from_le_bytes(b),
        Endian::Big => u16::from_be_bytes(b),
    })
}

pub(crate) fn u32_e(d: &[u8], off: usize, e: Endian) -> Result<u32, Error> {
    let b = array(d, off)?;
    Ok(match e {
        Endian::Little => u32::from_le_bytes(b),
        Endian::Big => u32::from_be_bytes(b),
    })
}

pub(crate) fn u64_e(d: &[u8], off: usize, e: Endian) -> Result<u64, Error> {
    let b = array(d, off)?;
    Ok(match e {
        Endian::Little => u64::from_le_bytes(b),
        Endian::Big => u64::from_be_bytes(b),
    })
}
