//! `payload.sniff-scan`: a search, not a parse. When no header says where the compressed payload is,
//! look through the image for the longer stream signatures `scripts/extract-vmlinux` tries
//! (`docs/facts-kallsyms.md` section 5) and report every offset with the evidence behind it.
//!
//! A hit is a candidate, never a finding: a signature of three to six bytes occurs by chance in any
//! large file. The evidence says how much was checked (the signature length, and whether the header
//! after it parses, where the crate reads one); the only proof is that the caller's decompressor
//! inflates the range to a kernel (`Payload::decompress_validated`). The work is bounded by the image
//! and the cap: the scan looks at each position once, stops after [`MAX_CANDIDATES`] hits (or the cap
//! given), and each header check reads a bounded number of bytes (at most [`HEADER_WINDOW`] for gzip,
//! whose file name and comment have no length limit).

use crate::Error;
use crate::gzip::GzipHeader;
use crate::lz4::Lz4LegacyBlocks;
use crate::lzma::LzmaHeader;
use crate::payload::Compression;
use crate::xz::XzStreamHeader;
use crate::zstd::ZstdFrameHeader;

/// The most candidates reported unless a smaller cap is asked for.
pub const MAX_CANDIDATES: usize = 4096;

/// The most bytes of a candidate the gzip header check reads.
const HEADER_WINDOW: usize = 4096;

/// The signatures searched for, and nothing else.
const SIGNATURES: [(&[u8], Compression); 7] = [
    (&[0x1f, 0x8b, 0x08], Compression::Gzip),
    (&[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00], Compression::Xz),
    (b"BZh", Compression::Bzip2),
    (&[0x5d, 0x00, 0x00, 0x00], Compression::Lzma),
    (&[0x89, 0x4c, 0x5a], Compression::Lzo),
    (&[0x02, 0x21, 0x4c, 0x18], Compression::Lz4),
    (&[0x28, 0xb5, 0x2f, 0xfd], Compression::Zstd),
];

/// Bytes of an `.lzma` header the shape check reads: the Properties byte and the Dictionary Size.
const LZMA_SHAPE_LEN: usize = 5;

/// An `.lzma` header whose Properties are not the usual `0x5d` (lc 3, lp 0, pb 2). The format has no magic number;
/// what it does say (`lzma-file-format` 1.1.1 and 1.1.2) is that the Properties byte is at most 224 and that, for
/// portability, the Dictionary Size is 2^n or 2^n + 2^(n-1), with LZMA Utils writing 2^16 to 2^25. Kernels built
/// for other targets use other properties (an `OpenWrt` MIPS build was seen with lc 1, lp 2, pb 2 and an 8 MiB
/// dictionary), and a dictionary that is not a multiple of 2^24 is not matched by the `5d 00 00 00` signature.
/// This is a shape, not a signature: one position in about 10^8 matches by chance, and the scan reports it like any
/// other candidate for the caller's decoder to decide.
fn lzma_shape(rest: &[u8]) -> bool {
    let (Some(&prop), Some(dict)) = (rest.first(), rest.get(1..LZMA_SHAPE_LEN)) else {
        return false;
    };
    if rest.len() < LzmaHeader::LEN || prop > 224 {
        return false;
    }
    let dict = u32::from_le_bytes([dict[0], dict[1], dict[2], dict[3]]);
    if dict < 1 << 16 {
        return false;
    }
    let n = dict.ilog2();
    dict == 1 << n || dict == (1 << n) + (1 << (n - 1))
}

/// One place in the image where a stream signature matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Candidate {
    /// Offset of the signature from the start of the image.
    pub offset: usize,
    /// The format the signature names.
    pub format: Compression,
    /// How many bytes of signature matched.
    pub signature_len: usize,
    /// Whether the format's own header, read at this offset, parses: `Some` for gzip (RFC 1952 header
    /// with no reserved flag), Zstandard (RFC 8878 frame header), xz (Stream Header with its CRC-32), LZ4
    /// legacy (a first block that fits in the image) and `.lzma`, which has no magic number, so there it says
    /// no more than that the 13 header bytes are present. `None` where the crate reads no header (bzip2,
    /// lzo), and for a gzip header that does not end within the bytes read.
    pub header_ok: Option<bool>,
}

/// An iterator over the candidates in an image, in offset order.
#[derive(Debug, Clone)]
pub struct PayloadScan<'a> {
    d: &'a [u8],
    pos: usize,
    emitted: usize,
    cap: usize,
    capped: bool,
}

impl<'a> PayloadScan<'a> {
    /// Scans `d` for at most [`MAX_CANDIDATES`] candidates.
    #[must_use]
    pub const fn new(d: &'a [u8]) -> Self {
        Self::with_cap(d, MAX_CANDIDATES)
    }

    /// Scans `d` for at most `cap` candidates (a `cap` above [`MAX_CANDIDATES`] is lowered to it).
    #[must_use]
    pub const fn with_cap(d: &'a [u8], cap: usize) -> Self {
        Self {
            d,
            pos: 0,
            emitted: 0,
            cap: if cap > MAX_CANDIDATES {
                MAX_CANDIDATES
            } else {
                cap
            },
            capped: false,
        }
    }

    /// Whether the scan stopped at its cap with more candidates still in the image. Meaningful once the
    /// iterator has returned `None`.
    #[must_use]
    pub const fn capped(&self) -> bool {
        self.capped
    }

    fn find(&mut self) -> Option<Candidate> {
        while self.pos < self.d.len() {
            let at = self.pos;
            self.pos += 1;
            let rest = &self.d[at..];
            for &(sig, format) in &SIGNATURES {
                if rest.starts_with(sig) {
                    let header_ok = header_ok(format, rest);
                    return Some(Candidate {
                        offset: at,
                        format,
                        signature_len: sig.len(),
                        header_ok,
                    });
                }
            }
            if lzma_shape(rest) {
                return Some(Candidate {
                    offset: at,
                    format: Compression::Lzma,
                    signature_len: LZMA_SHAPE_LEN,
                    header_ok: Some(true),
                });
            }
        }
        None
    }
}

/// The header check behind [`Candidate::header_ok`], reading a bounded number of bytes of `rest`.
fn header_ok(format: Compression, rest: &[u8]) -> Option<bool> {
    match format {
        Compression::Gzip => {
            let window = rest.get(..HEADER_WINDOW).unwrap_or(rest);
            match GzipHeader::parse(window) {
                // The header may end beyond the window: not decided.
                Err(Error::Truncated) if window.len() < rest.len() => None,
                r => Some(r.is_ok()),
            }
        }
        Compression::Zstd => Some(ZstdFrameHeader::parse(rest).is_ok()),
        Compression::Xz => Some(XzStreamHeader::parse(rest).is_ok()),
        Compression::Lzma => Some(LzmaHeader::parse(rest).is_ok()),
        Compression::Lz4 => Some(
            Lz4LegacyBlocks::parse(rest)
                .is_ok_and(|mut blocks| matches!(blocks.next(), Some(Ok(_)))),
        ),
        _ => None,
    }
}

impl Iterator for PayloadScan<'_> {
    type Item = Candidate;

    fn next(&mut self) -> Option<Candidate> {
        if self.emitted >= self.cap {
            if !self.capped && self.find().is_some() {
                self.capped = true;
            }
            return None;
        }
        let c = self.find()?;
        self.emitted += 1;
        Some(c)
    }
}
