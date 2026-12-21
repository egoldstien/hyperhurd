//! `meta.ikconfig` and `meta.ikheaders`: the two archives a kernel can carry about its own build.
//!
//! `kernel/configs.c` places the ASCII `IKCFG_ST`, the gzipped `.config` and the ASCII `IKCFG_ED` in `.rodata`.
//! `kernel/kheaders.c` places `kheaders_data.tar.xz` there with no text marker, so it can only be found as an xz
//! stream (the `.xz` file format, sections 2.1 and 4). See `docs/sources.md`, "`init_uts_ns`, IKCONFIG and the
//! version strings". Both are searches, and neither decompresses anything itself.

use crate::Error;
use crate::bytes::{slice, u8_at, u32_le};
use crate::crc32::crc32;
use crate::decompress::{DecompressError, Decompressor, decompress_into};
use crate::gzip::{GzipHeader, GzipTrailer};
use crate::payload::Compression;
use core::fmt;

const IKCFG_START: &[u8] = b"IKCFG_ST";
const IKCFG_END: &[u8] = b"IKCFG_ED";

/// The longest gzipped configuration looked for. A distribution's compresses to tens of kilobytes.
pub const MAX_IKCONFIG: usize = 4 << 20;

/// The most start markers followed by a gzip header that are tried.
const MAX_STARTS: usize = 16;

/// The gzipped configuration inside an image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct IkConfig<'a> {
    /// Offset of the gzip member (the byte after `IKCFG_ST`) in the slice that was searched.
    pub offset: usize,
    /// The gzip member, up to `IKCFG_ED`.
    pub data: &'a [u8],
    /// The member's header.
    pub header: GzipHeader<'a>,
    /// The member's last eight bytes.
    pub trailer: GzipTrailer,
}

/// Why the text of a configuration could not be produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IkConfigError {
    /// The caller's decompressor failed, or the output passes the cap.
    Decompress(DecompressError),
    /// The output does not match the length and CRC-32 of the gzip trailer.
    Trailer,
    /// The output does not start with the heading a kernel configuration has.
    Heading,
}

impl fmt::Display for IkConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decompress(e) => e.fmt(f),
            Self::Trailer => {
                f.write_str("the inflated configuration does not match its gzip trailer")
            }
            Self::Heading => f.write_str("the inflated text is not a kernel configuration"),
        }
    }
}

impl core::error::Error for IkConfigError {}

/// The architecture and version a configuration's heading names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ConfigHeading<'a> {
    /// The `$(ARCH)` of the build, for example `x86`.
    pub arch: &'a [u8],
    /// The `$(KERNELVERSION)` of the build, for example `6.6.87.2`; it has no local version suffix.
    pub version: &'a [u8],
}

/// Reads the heading of a `.config`, as `scripts/kconfig` writes it: `#`, `# Automatically generated file; DO
/// NOT EDIT.`, `# Linux/<arch> <version> Kernel Configuration`.
#[must_use]
pub fn config_heading(text: &[u8]) -> Option<ConfigHeading<'_>> {
    let rest = text.strip_prefix(b"#\n# Automatically generated file; DO NOT EDIT.\n# Linux/")?;
    let end = rest.iter().take(256).position(|&b| b == b'\n')?;
    let line = rest.get(..end)?.strip_suffix(b" Kernel Configuration")?;
    let space = line.iter().position(|&b| b == b' ')?;
    Some(ConfigHeading {
        arch: line.get(..space)?,
        version: line.get(space + 1..)?,
    })
}

impl IkConfig<'_> {
    /// Inflates the configuration with the caller's decompressor into `buf`, at most `cap` bytes, and checks
    /// the result against the gzip trailer and the configuration heading.
    ///
    /// # Errors
    ///
    /// See [`IkConfigError`].
    pub fn text<'b, D: Decompressor + ?Sized>(
        &self,
        dec: &mut D,
        buf: &'b mut [u8],
        cap: usize,
    ) -> Result<&'b [u8], IkConfigError> {
        let out = decompress_into(dec, Compression::Gzip, self.data, buf, cap)
            .map_err(IkConfigError::Decompress)?;
        if !self.trailer.verify(out) {
            return Err(IkConfigError::Trailer);
        }
        if config_heading(out).is_none() {
            return Err(IkConfigError::Heading);
        }
        Ok(out)
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    let &first = needle.first()?;
    let mut at = 0;
    loop {
        at += hay.get(at..)?.iter().position(|&b| b == first)?;
        if hay.get(at..)?.starts_with(needle) {
            return Some(at);
        }
        at += 1;
    }
}

/// Finds the embedded configuration: the first `IKCFG_ST` that a gzip member header follows and that an
/// `IKCFG_ED` closes within [`MAX_IKCONFIG`] bytes.
///
/// # Errors
///
/// [`Error::Missing`] when no start marker with a gzip header is there (the kernel was built without
/// `CONFIG_IKCONFIG`, or has it as a module, or the image is still compressed), [`Error::Truncated`] when the image
/// ends before the end marker, [`Error::Limit`] when no end marker is within the cap.
pub fn find_ikconfig(d: &[u8]) -> Result<IkConfig<'_>, Error> {
    let mut pos = 0;
    let mut tried = 0;
    let mut why = Error::Missing;
    while tried < MAX_STARTS {
        let Some(rel) = d.get(pos..).and_then(|t| find(t, IKCFG_START)) else {
            break;
        };
        let offset = pos + rel + IKCFG_START.len();
        pos += rel + 1;
        let tail = d.get(offset..).unwrap_or(&[]);
        if !tail.starts_with(&[0x1f, 0x8b, 0x08]) {
            continue;
        }
        tried += 1;
        let window = tail
            .get(..tail.len().min(MAX_IKCONFIG + IKCFG_END.len()))
            .unwrap_or(tail);
        let cut = if window.len() < tail.len() {
            Error::Limit
        } else {
            Error::Truncated
        };
        let Ok(header) = GzipHeader::parse(window) else {
            why = cut;
            continue;
        };
        // The end marker cannot start before the eight bytes of the trailer.
        let after = header.data_offset + 8;
        let Some(len) = window.get(after..).and_then(|w| find(w, IKCFG_END)) else {
            why = cut;
            continue;
        };
        let data = slice(window, 0, after + len)?;
        return Ok(IkConfig {
            offset,
            data,
            header,
            trailer: GzipTrailer::parse_end(data)?,
        });
    }
    Err(why)
}

const XZ_MAGIC: &[u8] = &[0xfd, b'7', b'z', b'X', b'Z', 0x00];
const XZ_FOOTER_MAGIC: &[u8] = b"YZ";

/// The longest xz stream looked for.
pub const MAX_XZ_STREAM: usize = 64 << 20;

/// The most well-formed stream headers that are followed to a footer in one search.
const MAX_XZ_STARTS: usize = 32;

/// The most footers with a good CRC whose index is checked for one header.
const MAX_XZ_FOOTERS: usize = 16;

/// The byte range of one complete xz stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XzRange {
    /// Offset of the stream header in the slice that was searched.
    pub offset: usize,
    /// Length from the header magic to the footer magic, both included.
    pub length: usize,
}

/// A multibyte integer of the xz format (section 1.2): seven bits a byte, low bits first, at most nine bytes.
fn multibyte(d: &[u8], pos: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for i in 0..9 {
        let b = u8_at(d, *pos).ok()?;
        *pos += 1;
        v |= u64::from(b & 0x7f) << (7 * i);
        if b & 0x80 == 0 {
            return (b != 0 || i == 0).then_some(v);
        }
    }
    None
}

/// True when `index` (indicator, records, padding, CRC-32) describes blocks that fill `blocks` bytes exactly.
fn index_matches(index: &[u8], blocks: usize) -> bool {
    let Some(crc_at) = index.len().checked_sub(4) else {
        return false;
    };
    let Ok(stored) = u32_le(index, crc_at) else {
        return false;
    };
    let body = index.get(..crc_at).unwrap_or(&[]);
    if body.first() != Some(&0) || crc32(body) != stored {
        return false;
    }
    let mut pos = 1;
    let Some(records) = multibyte(body, &mut pos) else {
        return false;
    };
    let mut total = 0u64;
    for _ in 0..records {
        // Each record takes at least two bytes of the index, so the count is bounded by its length.
        let (Some(unpadded), Some(_)) = (multibyte(body, &mut pos), multibyte(body, &mut pos))
        else {
            return false;
        };
        let Some(sum) = unpadded
            .checked_next_multiple_of(4)
            .and_then(|p| total.checked_add(p))
        else {
            return false;
        };
        total = sum;
    }
    let pad = body.get(pos..).unwrap_or(&[]);
    pad.len() < 4 && pad.iter().all(|&b| b == 0) && u64::try_from(blocks) == Ok(total)
}

impl XzRanges<'_> {
    /// The length of the stream at the start of `d`, whose header carries `flags`.
    fn stream_length(&mut self, d: &[u8], flags: &[u8]) -> Option<usize> {
        let mut checked = 0;
        let mut from = 12;
        while checked < MAX_XZ_FOOTERS {
            let magic = from + d.get(from..).and_then(|t| find(t, XZ_FOOTER_MAGIC))?;
            from = magic + 1;
            // CRC-32, Backward Size and Stream Flags are the ten bytes before the magic.
            let Some(footer) = magic.checked_sub(10) else {
                continue;
            };
            let end = magic + 2;
            if end % 4 != 0 || d.get(magic - 2..magic) != Some(flags) {
                continue;
            }
            let (Ok(stored), Ok(backward)) = (u32_le(d, footer), u32_le(d, footer + 4)) else {
                continue;
            };
            if d.get(footer + 4..magic).map(crc32) != Some(stored) {
                continue;
            }
            checked += 1;
            let Some(index) = usize::try_from(backward)
                .ok()
                .and_then(|b| b.checked_add(1))
                .and_then(|b| b.checked_mul(4))
                .and_then(|len| footer.checked_sub(len))
                .filter(|&i| i >= 12)
            else {
                continue;
            };
            let Some(left) = self.budget.checked_sub(footer - index) else {
                // A shorter index further on may still be affordable.
                self.exhausted = true;
                continue;
            };
            self.budget = left;
            if d.get(index..footer)
                .is_some_and(|x| index_matches(x, index - 12))
            {
                return Some(end);
            }
        }
        None
    }
}

/// Every complete xz stream in an image: see [`find_xz_streams`].
#[derive(Debug, Clone)]
pub struct XzRanges<'a> {
    data: &'a [u8],
    pos: usize,
    starts: usize,
    /// Index bytes that may still be checksummed, over the whole search.
    budget: usize,
    exhausted: bool,
}

impl XzRanges<'_> {
    /// True when an index was left unchecked because the search had used up its CRC-32 budget, twice the length of
    /// the input: a stream may then be missing. Meaningful once the iterator has returned `None`.
    #[must_use]
    pub const fn budget_exhausted(&self) -> bool {
        self.exhausted
    }
}

impl Iterator for XzRanges<'_> {
    type Item = XzRange;

    fn next(&mut self) -> Option<XzRange> {
        while self.starts < MAX_XZ_STARTS {
            let at = self.pos + find(self.data.get(self.pos..)?, XZ_MAGIC)?;
            self.pos = at + 1;
            let tail = self.data.get(at..)?;
            let Ok(head) = slice(tail, 0, 12) else {
                continue;
            };
            let flags = head.get(6..8).unwrap_or(&[]);
            // Reserved bits are zero, and the header's CRC-32 covers the two flag bytes.
            let valid = matches!(flags, [0, check] if check & 0xf0 == 0)
                && u32_le(head, 8) == Ok(crc32(flags));
            if !valid {
                continue;
            }
            self.starts += 1;
            let window = tail.get(..tail.len().min(MAX_XZ_STREAM)).unwrap_or(tail);
            if let Some(length) = self.stream_length(window, flags) {
                self.pos = at + length;
                return Some(XzRange { offset: at, length });
            }
        }
        None
    }
}

/// Iterates over the complete xz streams in `d`, in file order: a header with its CRC-32, a footer with the same
/// flags and its CRC-32, and an index between them whose records add up to the bytes after the header.
///
/// `CONFIG_IKHEADERS` puts one such stream (`kheaders_data.tar.xz`) in the image with nothing to name it, so each
/// result is a candidate: a built-in initramfs or firmware can be xz too, and only the inflated tar tells them
/// apart. At most 32 well-formed headers are followed, each for at most [`MAX_XZ_STREAM`] bytes, and the indexes
/// checksummed add up to at most twice the length of `d` ([`XzRanges::budget_exhausted`]).
#[must_use]
pub fn find_xz_streams(d: &[u8]) -> XzRanges<'_> {
    XzRanges {
        data: d,
        pos: 0,
        starts: 0,
        budget: d.len().saturating_mul(2),
        exhausted: false,
    }
}
