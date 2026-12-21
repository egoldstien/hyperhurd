//! Firmware volume header, attributes and extension header (PI 1.9 Vol 3 3.2.1.1, 3.2.2).
//!
//! Field offsets are the running sum of the field sizes the specification prints (`docs/sources.md`); they are
//! derived, not printed, and no real volume has confirmed them.

use crate::{Error, Guid};

/// Bytes before the block map: 16 + 16 + 8 + 4 + 4 + 2 + 2 + 2 + 1 + 1.
pub const FIXED_LEN: usize = 56;
/// `Signature`: the ASCII bytes `_FVH`.
pub const SIGNATURE: [u8; 4] = *b"_FVH";

/// `EFI_FVB2_*` attribute bits (3.2.1.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FvAttributes(pub u32);

impl FvAttributes {
    /// `EFI_FVB2_ERASE_POLARITY`: the truth value of every FFS state bit (2.2.8.1).
    pub const ERASE_POLARITY: u32 = 0x0000_0800;
    /// `EFI_FVB2_MEMORY_MAPPED`.
    pub const MEMORY_MAPPED: u32 = 0x0000_0400;
    /// `EFI_FVB2_WRITE_STATUS`.
    pub const WRITE_STATUS: u32 = 0x0000_0020;
    /// `EFI_FVB2_ALIGNMENT` mask.
    pub const ALIGNMENT: u32 = 0x001f_0000;
    /// `EFI_FVB2_WEAK_ALIGNMENT`.
    pub const WEAK_ALIGNMENT: u32 = 0x8000_0000;

    /// Whether the erase polarity bit is set (erased flash reads 1).
    #[must_use]
    pub const fn erase_polarity(self) -> bool {
        self.0 & Self::ERASE_POLARITY != 0
    }

    /// The alignment exponent field (`EFI_FVB2_ALIGNMENT_n` is 2^n bytes).
    #[must_use]
    pub const fn alignment_exponent(self) -> u32 {
        (self.0 & Self::ALIGNMENT) >> 16
    }
}

/// The file system a volume declares in `FileSystemGuid`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FsKind {
    /// `EFI_FIRMWARE_FILE_SYSTEM2_GUID`.
    Ffs2,
    /// `EFI_FIRMWARE_FILE_SYSTEM3_GUID` (large files allowed).
    Ffs3,
    /// Anything else: reported, not refused.
    Other(Guid),
}

/// `EFI_FIRMWARE_FILE_SYSTEM2_GUID` (3.2.2.1).
pub const FFS2_GUID: Guid = Guid::from_fields(
    0x8C8C_E578,
    0x8A3D,
    0x4f1c,
    [0x99, 0x35, 0x89, 0x61, 0x85, 0xC3, 0x2D, 0xD3],
);
/// `EFI_FIRMWARE_FILE_SYSTEM3_GUID` (3.2.2.2).
pub const FFS3_GUID: Guid = Guid::from_fields(
    0x5473_C07A,
    0x3DCB,
    0x4dca,
    [0xBD, 0x6F, 0x1E, 0x96, 0x89, 0xE7, 0x34, 0x9A],
);

impl FsKind {
    /// Classify a `FileSystemGuid`.
    #[must_use]
    pub fn from_guid(g: Guid) -> Self {
        if g == FFS2_GUID {
            Self::Ffs2
        } else if g == FFS3_GUID {
            Self::Ffs3
        } else {
            Self::Other(g)
        }
    }
}

/// One `EFI_FV_BLOCK_MAP_ENTRY`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct BlockMapEntry {
    /// `NumBlocks`.
    pub num_blocks: u32,
    /// `Length` of each block.
    pub length: u32,
}

/// A parsed, checked `EFI_FIRMWARE_VOLUME_HEADER`.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct FvHeader<'a> {
    header: &'a [u8],
    /// `FileSystemGuid`.
    pub file_system: FsKind,
    /// `FvLength`: the whole volume, header included.
    pub fv_length: u64,
    /// `Attributes`.
    pub attributes: FvAttributes,
    /// `HeaderLength`.
    pub header_length: usize,
    /// `ExtHeaderOffset`, 0 for none.
    pub ext_header_offset: usize,
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}
fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

impl<'a> FvHeader<'a> {
    /// Parse and check the header at the start of `buf`.
    ///
    /// Checked: `_FVH`; `HeaderLength` even, at least the fixed part plus the `{0,0}` terminator, inside `buf`; the
    /// 16-bit sum of the header is zero; `Reserved` zero; `Revision` 2; `FvLength` at least `HeaderLength` and inside
    /// `buf`; the block map ends with `{0,0}` inside the header.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] or [`Error::Invalid`].
    pub fn parse(buf: &'a [u8]) -> Result<Self, Error> {
        if buf.len() < FIXED_LEN {
            return Err(Error::Truncated);
        }
        if buf[40..44] != SIGNATURE {
            return Err(Error::Invalid("firmware volume signature is not _FVH"));
        }
        let header_length = usize::from(u16_at(buf, 48));
        if header_length % 2 != 0 || header_length < FIXED_LEN + 8 {
            return Err(Error::Invalid("HeaderLength is odd or too small"));
        }
        let header = buf.get(..header_length).ok_or(Error::Truncated)?;
        let sum = header.chunks_exact(2).fold(0u16, |a, c| {
            a.wrapping_add(u16::from_le_bytes([c[0], c[1]]))
        });
        if sum != 0 {
            return Err(Error::Invalid(
                "firmware volume header checksum is not zero",
            ));
        }
        if buf[54] != 0 {
            return Err(Error::Invalid("Reserved is not zero"));
        }
        if buf[55] != 2 {
            return Err(Error::Invalid("Revision is not 2"));
        }
        let fv_length = u64::from_le_bytes(buf[32..40].try_into().map_err(|_| Error::Truncated)?);
        if fv_length < header_length as u64 {
            return Err(Error::Invalid("FvLength is smaller than the header"));
        }
        if fv_length > buf.len() as u64 {
            return Err(Error::Truncated);
        }
        let this = Self {
            header,
            file_system: FsKind::from_guid(Guid::from_bytes(
                buf[16..32].try_into().map_err(|_| Error::Truncated)?,
            )),
            fv_length,
            attributes: FvAttributes(u32_at(buf, 44)),
            header_length,
            ext_header_offset: usize::from(u16_at(buf, 52)),
        };
        if !this.block_map().any(|e| e.is_none()) {
            return Err(Error::Invalid("block map has no {0,0} terminator"));
        }
        Ok(this)
    }

    /// The block map entries; the terminating `{0,0}` is yielded as `None` and ends the iteration.
    pub fn block_map(&self) -> impl Iterator<Item = Option<BlockMapEntry>> + 'a {
        let mut chunks = self.header[FIXED_LEN..].chunks_exact(8);
        let mut done = false;
        core::iter::from_fn(move || {
            if done {
                return None;
            }
            let c = chunks.next()?;
            let e = BlockMapEntry {
                num_blocks: u32_at(c, 0),
                length: u32_at(c, 4),
            };
            if e.num_blocks == 0 && e.length == 0 {
                done = true;
                return Some(None);
            }
            Some(Some(e))
        })
    }

    /// The extension header and its entries when `ExtHeaderOffset` is non-zero.
    ///
    /// `ExtEntrySize` is read as including its own 4-byte prefix; that is **unverified** (`docs/sources.md`).
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] / [`Error::Invalid`] when the extension does not fit in `volume`.
    pub fn ext_header(&self, volume: &'a [u8]) -> Result<Option<ExtHeader<'a>>, Error> {
        if self.ext_header_offset == 0 {
            return Ok(None);
        }
        let at = self.ext_header_offset;
        let head = volume.get(at..at + 20).ok_or(Error::Truncated)?;
        let size = usize::try_from(u32_at(head, 16)).map_err(|_| Error::Truncated)?;
        if size < 20 {
            return Err(Error::Invalid(
                "ExtHeaderSize is smaller than the extension header",
            ));
        }
        let whole = volume
            .get(at..at.checked_add(size).ok_or(Error::Truncated)?)
            .ok_or(Error::Truncated)?;
        Ok(Some(ExtHeader {
            fv_name: Guid::from_bytes(head[..16].try_into().map_err(|_| Error::Truncated)?),
            entries: &whole[20..],
        }))
    }
}

/// `EFI_FIRMWARE_VOLUME_EXT_HEADER`.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct ExtHeader<'a> {
    /// `FvName`.
    pub fv_name: Guid,
    entries: &'a [u8],
}

/// One extension entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ExtEntry<'a> {
    /// `EFI_FV_EXT_TYPE_*`: OEM 0x01, GUID 0x0002, `USED_SIZE` 0x03.
    pub ext_type: u16,
    /// The entry bytes after its 4-byte prefix.
    pub data: &'a [u8],
}

impl<'a> ExtHeader<'a> {
    /// The entries; an entry whose size is below 4 or overruns the header ends the walk with an error.
    pub fn entries(&self) -> impl Iterator<Item = Result<ExtEntry<'a>, Error>> + 'a {
        let mut rest = self.entries;
        core::iter::from_fn(move || {
            if rest.is_empty() {
                return None;
            }
            let Some(head) = rest.get(..4) else {
                rest = &[];
                return Some(Err(Error::Truncated));
            };
            let size = usize::from(u16_at(head, 0));
            let kind = u16_at(head, 2);
            if size < 4 || size > rest.len() {
                rest = &[];
                return Some(Err(Error::Invalid("extension entry size is out of range")));
            }
            let data = &rest[4..size];
            rest = &rest[size..];
            Some(Ok(ExtEntry {
                ext_type: kind,
                data,
            }))
        })
    }
}
