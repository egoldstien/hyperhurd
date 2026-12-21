//! The Authenticode image digest, as byte ranges streamed to a caller-supplied function.
//!
//! Procedure: `docs/sources.md` A6 to A8 (the 2008 Authenticode document, steps 3 to 14) and P23
//! (the PE page's Appendix A). The crate holds no hash algorithm: [`Image::digest_update`] calls a
//! closure with the bytes in order, in chunks of at most [`crate::Limits::digest_chunk`].
//!
//! Two points are **unverified** and shape the code:
//! - C1: the 2008 document hashes data between the last section and the certificate table, the
//!   page's Appendix A says it is not hashed. [`Trailing`] makes the choice explicit; the default
//!   follows the 2008 document because it is the only source that states an algorithm.
//! - C2: the header region is hashed up to `SizeOfHeaders` (A7 step 8). The page does not list it.
//!
//! C6 (settled by measurement): A6 step 14's `SUM_OF_BYTES_HASHED` arithmetic does not reproduce real
//! signatures when the file has bytes between the headers and the first section or between sections.
//! Every signed file checked reproduces its digest when all bytes are hashed except the `CheckSum`
//! field, the certificate directory entry and the certificate table, so gaps are hashed
//! ([`RangeKind::Gap`]) and trailing data follows [`Trailing`].

use alloc::vec::Vec;
use core::ops::Range;

use crate::error::{Error, Result};
use crate::image::Image;

/// What to do with bytes after the last section and before (or without) the certificate table (C1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Trailing {
    /// Hash them, as the 2008 Authenticode document's step 14 does (A8). The default.
    #[default]
    Hash,
    /// Do not hash them, as the PE page's Appendix A exclusion 3 says (P23).
    Skip,
}

/// Which part of the image a hashed range is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RangeKind {
    /// Header bytes before the `CheckSum` field (A6 step 3).
    HeaderBeforeChecksum,
    /// Header bytes after the `CheckSum` field up to the certificate directory entry, or to the
    /// end of the headers when the image has no such entry (A6 step 5).
    HeaderAfterChecksum,
    /// Header bytes after the certificate directory entry to `SizeOfHeaders` (A6 step 7).
    HeaderAfterCertificateEntry,
    /// The raw data of the section at this index of the section table (A7 steps 11 to 13).
    Section(usize),
    /// Bytes between the headers (or the previous section) and the next section's raw data.
    /// They are hashed: signed Windows files only reproduce their digests that way (C6).
    Gap,
    /// Bytes after the last hashed section, excluding the certificate table (A8, C1).
    Trailing,
}

/// One contiguous run of file bytes that enters the digest, in digest order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashRange {
    /// File offsets, half open.
    pub range: Range<u64>,
    /// What the range is.
    pub kind: RangeKind,
}

fn push(out: &mut Vec<HashRange>, start: u64, end: u64, kind: RangeKind) {
    if end > start {
        out.push(HashRange {
            range: start..end,
            kind,
        });
    }
}

/// [`push`] for a run that may contain the certificate table: the table's bytes are left out wherever it sits.
fn push_around(out: &mut Vec<HashRange>, run: Range<u64>, table: &Range<u64>, kind: RangeKind) {
    push(out, run.start, table.start.min(run.end), kind);
    push(out, table.end.max(run.start), run.end, kind);
}

impl Image<'_> {
    /// The byte ranges the Authenticode digest covers, in order. Empty ranges are omitted.
    ///
    /// Excluded: the 4-byte `CheckSum` field, the 8-byte certificate directory entry and the
    /// certificate table (A6, A8). Sections with `SizeOfRawData` zero are skipped and the rest
    /// are taken in ascending `PointerToRawData` order (A7). Where raw ranges overlap each other or
    /// the headers, each byte is hashed once, so a section's range can be shorter than its raw data
    /// or absent (this crate's rule, measured on signed files; A7 does not say).
    ///
    /// # Errors
    /// [`Error::Invalid`] when `SizeOfHeaders` is too small to hold the `CheckSum` field or the
    /// certificate directory entry it must skip.
    pub fn hash_ranges(&self, trailing: Trailing) -> Result<Vec<HashRange>> {
        let h = self.headers();
        let headers_end = u64::from(h.size_of_headers());
        let checksum = h.checksum_offset();
        if checksum + 4 > headers_end {
            return Err(Error::Invalid(
                "SizeOfHeaders ends inside the `CheckSum` field",
            ));
        }
        let mut out = Vec::with_capacity(self.sections().len() + 4);
        push(&mut out, 0, checksum, RangeKind::HeaderBeforeChecksum);
        match h.certificate_entry_offset() {
            Some(entry) => {
                if entry < checksum + 4 || entry + 8 > headers_end {
                    return Err(Error::Invalid(
                        "certificate directory entry outside the hashed headers",
                    ));
                }
                push(
                    &mut out,
                    checksum + 4,
                    entry,
                    RangeKind::HeaderAfterChecksum,
                );
                push(
                    &mut out,
                    entry + 8,
                    headers_end,
                    RangeKind::HeaderAfterCertificateEntry,
                );
            }
            None => push(
                &mut out,
                checksum + 4,
                headers_end,
                RangeKind::HeaderAfterChecksum,
            ),
        }
        // Empty when there is no table, so `push_around` then keeps the whole run.
        let table = self
            .certificates()
            .map_or(u64::MAX..u64::MAX, |t| t.start()..t.end());
        let mut last_end = headers_end;
        let mut order: Vec<(usize, &crate::section::Section)> =
            self.sections().sections().iter().enumerate().collect();
        order.retain(|(_, s)| s.has_raw_data());
        order.sort_by_key(|(_, s)| s.pointer_to_raw_data);
        for (index, s) in order {
            let r = s.checked_raw_range(self.bytes().len())?;
            // Bytes between the end of the previous hashed region and this section are hashed
            // (measured on signed Windows files, C6; the 2008 document does not say so).
            push_around(&mut out, last_end..r.start, &table, RangeKind::Gap);
            // Only what is not hashed yet: overlapping raw ranges put each byte in the digest once. The table
            // never overlaps a section or the headers (`Image::parse`).
            push(
                &mut out,
                r.start.max(last_end),
                r.end,
                RangeKind::Section(index),
            );
            last_end = last_end.max(r.end);
        }
        if trailing == Trailing::Hash {
            let file_end = self.bytes().len() as u64;
            // Everything after the last section except the table itself.
            push_around(&mut out, last_end..file_end, &table, RangeKind::Trailing);
        }
        Ok(out)
    }

    /// Pass the digest input to `update` in order, in chunks of at most `Limits::digest_chunk`
    /// bytes, and return the total number of bytes passed.
    ///
    /// # Errors
    /// The errors of [`Image::hash_ranges`].
    pub fn digest_update(&self, trailing: Trailing, mut update: impl FnMut(&[u8])) -> Result<u64> {
        let chunk = self.limits.digest_chunk.max(1);
        let mut total = 0u64;
        for r in self.hash_ranges(trailing)? {
            // Every range lies inside the buffer: header span and section ranges were checked in
            // `Image::parse`, and trailing ranges are bounded by the buffer length.
            let bytes =
                crate::bytes::slice(self.bytes(), r.range.start, r.range.end - r.range.start)?;
            for piece in bytes.chunks(chunk) {
                update(piece);
                total += piece.len() as u64;
            }
        }
        Ok(total)
    }
}
