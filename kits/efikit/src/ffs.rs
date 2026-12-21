//! Firmware file system file headers (PI 1.9 Vol 3 3.2.3.1, 2.2.3, 2.2.8). Offsets are the running sum of the printed
//! field sizes (derived). Files with `FFS_ATTRIB_LARGE_FILE` (`EFI_FFS_FILE_HEADER2`) are refused.

use crate::{Error, Guid};

/// Bytes of `EFI_FFS_FILE_HEADER`.
pub const HEADER_LEN: usize = 24;

/// `EFI_FFS_FILE_STATE` bits, after applying the erase polarity.
pub mod state {
    /// `EFI_FILE_HEADER_CONSTRUCTION`.
    pub const HEADER_CONSTRUCTION: u8 = 0x01;
    /// `EFI_FILE_HEADER_VALID`.
    pub const HEADER_VALID: u8 = 0x02;
    /// `EFI_FILE_DATA_VALID`.
    pub const DATA_VALID: u8 = 0x04;
    /// `EFI_FILE_MARKED_FOR_UPDATE`.
    pub const MARKED_FOR_UPDATE: u8 = 0x08;
    /// `EFI_FILE_DELETED`.
    pub const DELETED: u8 = 0x10;
    /// `EFI_FILE_HEADER_INVALID`.
    pub const HEADER_INVALID: u8 = 0x20;
}

/// `FFS_ATTRIB_LARGE_FILE`.
pub const ATTRIB_LARGE_FILE: u8 = 0x01;
/// `FFS_ATTRIB_CHECKSUM`.
pub const ATTRIB_CHECKSUM: u8 = 0x40;

/// A parsed file: header fields and its data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct File<'a> {
    /// `Name`.
    pub name: Guid,
    /// `EFI_FV_FILETYPE_*`.
    pub file_type: u8,
    /// `Attributes`.
    pub attributes: u8,
    /// The state bits with the erase polarity applied: a set bit is a true bit.
    pub state: u8,
    /// `IntegrityCheck.Checksum.File` as stored (not verified: the specification does not say how it sums).
    pub file_checksum: u8,
    /// The bytes between the header and `Size`; empty when the header is not valid.
    pub data: &'a [u8],
}

impl File<'_> {
    /// The most significant true state bit, which alone has meaning (2.2.8.1); 0 when none is true.
    #[must_use]
    pub const fn effective_state(&self) -> u8 {
        highest_state(self.state)
    }

    /// Whether the data may be used: `DATA_VALID`, or `MARKED_FOR_UPDATE` (usable only while no other file of the same
    /// name is `DATA_VALID`, which a caller must check, 2.2.8.5). A file under construction, deleted or with an invalid
    /// header is not.
    #[must_use]
    pub const fn is_usable(&self) -> bool {
        matches!(
            self.effective_state(),
            state::DATA_VALID | state::MARKED_FOR_UPDATE
        )
    }
}

const fn highest_state(bits: u8) -> u8 {
    let bits = bits & 0x3f;
    if bits == 0 {
        0
    } else {
        0x80 >> bits.leading_zeros()
    }
}

/// Parse the file at the start of `buf`; return it and the offset (from `buf`) of the next file, 8-byte aligned.
///
/// `erase_polarity` is the volume's `EFI_FVB2_ERASE_POLARITY`. A header that is still under construction or marked
/// invalid is not checksummed (2.2.5 does not) and its size is not trusted: the next file is taken to follow the
/// header, and `data` is empty. Otherwise the header checksum is verified: an 8-bit sum of the header with `State`
/// and the file checksum taken as zero must be zero.
///
/// # Errors
///
/// [`Error::Truncated`], [`Error::Invalid`] for a bad checksum or a size below the header, [`Error::Unsupported`]
/// for a large file.
pub fn parse(buf: &[u8], erase_polarity: bool) -> Result<(File<'_>, usize), Error> {
    let h = buf.get(..HEADER_LEN).ok_or(Error::Truncated)?;
    let attributes = h[19];
    let raw_state = h[23];
    let state = if erase_polarity {
        !raw_state
    } else {
        raw_state
    };
    let header_only = matches!(
        highest_state(state),
        0 | state::HEADER_CONSTRUCTION | state::HEADER_INVALID
    );
    let mut file = File {
        name: Guid::from_bytes(h[..16].try_into().map_err(|_| Error::Truncated)?),
        file_type: h[18],
        attributes,
        state,
        file_checksum: h[17],
        data: &[],
    };
    if header_only {
        return Ok((file, HEADER_LEN));
    }
    if attributes & ATTRIB_LARGE_FILE != 0 {
        return Err(Error::Unsupported(
            "FFS large files (header2) are not supported",
        ));
    }
    let size = usize::from(h[20]) | usize::from(h[21]) << 8 | usize::from(h[22]) << 16;
    if size < HEADER_LEN {
        return Err(Error::Invalid("file size is smaller than its header"));
    }
    let whole = buf.get(..size).ok_or(Error::Truncated)?;
    let sum = h.iter().enumerate().fold(0u8, |a, (i, b)| {
        if i == 17 || i == 23 {
            a
        } else {
            a.wrapping_add(*b)
        }
    });
    if sum != 0 {
        return Err(Error::Invalid("file header checksum is not zero"));
    }
    file.data = &whole[HEADER_LEN..];
    let next = size.checked_add(7).ok_or(Error::Truncated)? & !7;
    Ok((file, next))
}

/// Walk the files of a volume's data area. Free space (every header byte equal to the erase value) ends the walk;
/// files that are not usable ([`File::is_usable`]) are skipped; any error ends it after being reported once.
pub fn files(area: &[u8], erase_polarity: bool) -> impl Iterator<Item = Result<File<'_>, Error>> {
    let pad = if erase_polarity { 0xff } else { 0x00 };
    let mut rest = area;
    core::iter::from_fn(move || {
        loop {
            match rest.get(..HEADER_LEN) {
                None => {
                    let leftover = !rest.is_empty() && rest.iter().any(|b| *b != pad);
                    rest = &[];
                    return leftover.then_some(Err(Error::Truncated));
                }
                Some(h) if h.iter().all(|b| *b == pad) => {
                    rest = &[];
                    return None;
                }
                Some(_) => {}
            }
            match parse(rest, erase_polarity) {
                Ok((file, next)) => {
                    rest = rest.get(next..).unwrap_or(&[]);
                    if file.is_usable() {
                        return Some(Ok(file));
                    }
                }
                Err(e) => {
                    rest = &[];
                    return Some(Err(e));
                }
            }
        }
    })
}
