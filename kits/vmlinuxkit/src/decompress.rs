//! The decompressor seam (owner decision D2): the crate ships no codec. The caller implements
//! [`Decompressor`]; the crate hands it the exact byte range of the stream, the format it expects, and
//! an [`Output`] that refuses to grow past a cap the crate sets. Nothing here allocates: the caller owns
//! the output buffer.

use crate::Error;
use crate::bytes::u32_le;
use crate::lzma::LzmaHeader;
use crate::payload::{Compression, Payload, PayloadFormat};
use crate::validate::{ValidateError, Validated, validate_payload};
use crate::zboot::{ZbootHeader, is_size_of_headers};
use crate::zstd::ZstdFrameHeader;
use core::fmt;

/// Why a decompression through the seam failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecompressError {
    /// The output would pass the cap (or the buffer the caller gave).
    Limit,
    /// The decompressor does not handle the format it was handed.
    Unsupported,
    /// The decompressor found the stream damaged.
    Corrupt,
    /// The payload range or the format claim was wrong before any decompressor ran.
    Input(Error),
}

impl fmt::Display for DecompressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Limit => f.write_str("decompressed output would pass the cap"),
            Self::Unsupported => f.write_str("the decompressor does not handle this format"),
            Self::Corrupt => f.write_str("the compressed stream is damaged"),
            Self::Input(e) => write!(f, "the payload could not be handed over: {e}"),
        }
    }
}

impl core::error::Error for DecompressError {}

impl From<Error> for DecompressError {
    fn from(e: Error) -> Self {
        Self::Input(e)
    }
}

/// Where a decompressor writes. Its capacity is the smaller of the caller's buffer and the cap the crate
/// was given, and a write past it is an error rather than a panic or a reallocation.
#[derive(Debug)]
pub struct Output<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl<'a> Output<'a> {
    /// An empty output over `buf`, limited to `cap` bytes (and to `buf.len()`).
    pub fn new(buf: &'a mut [u8], cap: usize) -> Self {
        let n = cap.min(buf.len());
        Self {
            buf: &mut buf[..n],
            len: 0,
        }
    }

    /// The most bytes this output can hold.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.buf.len()
    }

    /// Bytes written so far.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether nothing was written.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The bytes written so far, for a decoder that copies from its own earlier output.
    #[must_use]
    pub fn written(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    /// Appends `data`.
    ///
    /// # Errors
    ///
    /// [`DecompressError::Limit`] when `data` does not fit; nothing is written then.
    pub fn write(&mut self, data: &[u8]) -> Result<(), DecompressError> {
        let end = self
            .len
            .checked_add(data.len())
            .ok_or(DecompressError::Limit)?;
        self.buf
            .get_mut(self.len..end)
            .ok_or(DecompressError::Limit)?
            .copy_from_slice(data);
        self.len = end;
        Ok(())
    }

    /// The unwritten space, for a decoder that writes in place; follow it with [`Output::advance`].
    pub fn spare_mut(&mut self) -> &mut [u8] {
        &mut self.buf[self.len..]
    }

    /// Marks `n` bytes of [`Output::spare_mut`] as written.
    ///
    /// # Errors
    ///
    /// [`DecompressError::Limit`] when `n` is more than the space left.
    pub fn advance(&mut self, n: usize) -> Result<(), DecompressError> {
        let end = self.len.checked_add(n).ok_or(DecompressError::Limit)?;
        if end > self.buf.len() {
            return Err(DecompressError::Limit);
        }
        self.len = end;
        Ok(())
    }
}

/// A decompressor the caller supplies. The crate never implements one.
pub trait Decompressor {
    /// Decompresses `input`, which is one whole stream in `format`, into `out`. Return
    /// [`DecompressError::Unsupported`] for a format this decompressor does not handle, and propagate
    /// the [`DecompressError::Limit`] that [`Output`] reports instead of dropping output.
    ///
    /// # Errors
    ///
    /// Whatever the decompressor finds wrong with the stream.
    fn decompress(
        &mut self,
        format: Compression,
        input: &[u8],
        out: &mut Output<'_>,
    ) -> Result<(), DecompressError>;
}

/// Runs `dec` over `input` and returns what it wrote to `buf`, at most `cap` bytes.
///
/// For a Zstandard or `.lzma` stream the header is read first: a stated content size above the cap is
/// refused as [`DecompressError::Limit`] before the decompressor runs, and an input without a readable
/// header is an [`DecompressError::Input`] error.
///
/// # Errors
///
/// The errors of [`Decompressor::decompress`], and the ones above.
pub fn decompress_into<'b, D: Decompressor + ?Sized>(
    dec: &mut D,
    format: Compression,
    input: &[u8],
    buf: &'b mut [u8],
    cap: usize,
) -> Result<&'b [u8], DecompressError> {
    let stated = match format {
        Compression::Zstd => ZstdFrameHeader::parse(input)?.content_size,
        Compression::Lzma => LzmaHeader::parse(input)?.uncompressed_size,
        _ => None,
    };
    if stated.is_some_and(|n| usize::try_from(n).map_or(true, |n| n > cap)) {
        return Err(DecompressError::Limit);
    }
    let mut out = Output::new(buf, cap);
    dec.decompress(format, input, &mut out)?;
    let n = out.len();
    Ok(&buf[..n])
}

impl Payload {
    /// The uncompressed size that the kernel build appends after a stream: the little-endian `u32` that follows
    /// this range in `image`. `None` for gzip, whose stream ends in its own size, for a payload that is not a
    /// compressed stream, for a v6.2 or v6.3 zboot image (which appends words of the kernel's PE header instead; see
    /// [`crate::ZbootHeader::uncompressed_size`]), and when the four bytes are not inside `image`.
    ///
    /// Meant for a payload this crate located (an x86 `bzImage` or an EFI zboot image); for a range the caller
    /// built it reads whatever follows. The value is the image's claim, not a checked fact.
    #[must_use]
    pub fn size_trailer(&self, image: &[u8]) -> Option<u32> {
        match self.format {
            PayloadFormat::Compressed(c) if c != Compression::Gzip => {
                let word = u32_le(image, self.offset.checked_add(self.length)?).ok()?;
                (!(ZbootHeader::is_present(image) && is_size_of_headers(word))).then_some(word)
            }
            _ => None,
        }
    }

    /// The payload bytes inside `image`.
    ///
    /// # Errors
    ///
    /// [`Error::OutOfRange`] when the range does not lie inside `image`.
    pub fn bytes<'a>(&self, image: &'a [u8]) -> Result<&'a [u8], Error> {
        let end = self
            .offset
            .checked_add(self.length)
            .ok_or(Error::OutOfRange)?;
        image.get(self.offset..end).ok_or(Error::OutOfRange)
    }

    /// Hands the exact payload range and its expected format to `dec` and returns the result, which
    /// is at most `cap` bytes and lies in `buf`.
    ///
    /// # Errors
    ///
    /// [`DecompressError::Unsupported`] when the payload is not a compressed stream (an ELF payload
    /// needs no decompressor; its bytes are [`Payload::bytes`]), [`DecompressError::Input`] when the
    /// range is outside the image, and the errors of [`decompress_into`].
    pub fn decompress<'b, D: Decompressor + ?Sized>(
        &self,
        image: &[u8],
        dec: &mut D,
        buf: &'b mut [u8],
        cap: usize,
    ) -> Result<&'b [u8], DecompressError> {
        let PayloadFormat::Compressed(format) = self.format else {
            return Err(DecompressError::Unsupported);
        };
        decompress_into(dec, format, self.bytes(image)?, buf, cap)
    }

    /// [`Payload::decompress`], then [`validate_payload`] on the result.
    ///
    /// # Errors
    ///
    /// [`PayloadError::Decompress`] or [`PayloadError::Validate`].
    pub fn decompress_validated<'b, D: Decompressor + ?Sized>(
        &self,
        image: &[u8],
        dec: &mut D,
        buf: &'b mut [u8],
        cap: usize,
    ) -> Result<Validated<'b>, PayloadError> {
        let out = self
            .decompress(image, dec, buf, cap)
            .map_err(PayloadError::Decompress)?;
        validate_payload(out).map_err(PayloadError::Validate)
    }
}

/// Why [`Payload::decompress_validated`] failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PayloadError {
    /// The seam failed.
    Decompress(DecompressError),
    /// The caller's decompressor returned bytes that are not a kernel image.
    Validate(ValidateError),
}

impl fmt::Display for PayloadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decompress(e) => e.fmt(f),
            Self::Validate(e) => e.fmt(f),
        }
    }
}

impl core::error::Error for PayloadError {}
