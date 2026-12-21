//! The attribute certificate table: locate it, walk its `WIN_CERTIFICATE` entries, hand out the blobs.
//!
//! Facts: `docs/sources.md` P13, P14 (the directory's first field is a **file offset**), P18 (placement),
//! P19 to P22 (entry layout, types, padding, the walk) and A2. This module never parses PKCS #7, DER or
//! `SpcIndirectDataContent`: it returns the bytes of `bCertificate` and nothing more (`cert.no-pkcs7`).
//!
//! Conflict C3: the PE format page says `dwLength` counts the 8-byte header and the zero padding; the
//! 2008 Authenticode document says it is the length of `bCertificate`. The walk only works if the header
//! is counted (it advances by `dwLength` from the entry start), so this module follows the page.
//! Conflict C4 (is the table always last?) is unverified, so a table that is not last is accepted.

use alloc::vec::Vec;
use core::ops::Range;

use crate::bytes;
use crate::error::{Error, Result};
use crate::limits::Limits;

/// `wRevision` 0x0100, the legacy revision (P20).
pub const WIN_CERT_REVISION_1_0: u16 = 0x0100;
/// `wRevision` 0x0200, the current revision (P20).
pub const WIN_CERT_REVISION_2_0: u16 = 0x0200;
/// `wCertificateType` 1, X.509 (P20).
pub const WIN_CERT_TYPE_X509: u16 = 1;
/// `wCertificateType` 2, a PKCS #7 `SignedData`; the type Authenticode uses (P20, A2).
pub const WIN_CERT_TYPE_PKCS_SIGNED_DATA: u16 = 2;
/// `wCertificateType` 3, reserved (P20).
pub const WIN_CERT_TYPE_RESERVED_1: u16 = 3;
/// `wCertificateType` 4, `TS_STACK_SIGNED` (P20).
pub const WIN_CERT_TYPE_TS_STACK_SIGNED: u16 = 4;

/// Size of the `WIN_CERTIFICATE` header: `dwLength`, `wRevision`, `wCertificateType` (P19).
const HEADER_LEN: u64 = 8;

/// One `WIN_CERTIFICATE` entry, borrowing the image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CertificateEntry<'a> {
    revision: u16,
    certificate_type: u16,
    blob: &'a [u8],
    entry_offset: u64,
    length: u32,
}

impl<'a> CertificateEntry<'a> {
    /// `wRevision`, raw. Unknown values are kept, never refused.
    #[must_use]
    pub fn revision(&self) -> u16 {
        self.revision
    }

    /// `wCertificateType`, raw. Unknown values are kept, never refused.
    #[must_use]
    pub fn certificate_type(&self) -> u16 {
        self.certificate_type
    }

    /// The bytes from entry offset 8 to `dwLength`. Zero padding inside `dwLength` is part of the
    /// blob; stripping it is the caller's job (C3).
    #[must_use]
    pub fn blob(&self) -> &'a [u8] {
        self.blob
    }

    /// File offset of the entry's first byte.
    #[must_use]
    pub fn entry_offset(&self) -> u64 {
        self.entry_offset
    }

    /// `dwLength` as stored (header and padding included, C3).
    #[must_use]
    pub fn length(&self) -> u32 {
        self.length
    }

    /// True for type 2, a PKCS #7 `SignedData`, the type Authenticode uses (A2). The content is not parsed.
    #[must_use]
    pub fn is_pkcs_signed_data(&self) -> bool {
        self.certificate_type == WIN_CERT_TYPE_PKCS_SIGNED_DATA
    }
}

/// The attribute certificate table of an image: its place in the file and its entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateTable<'a> {
    start: u64,
    size: u32,
    entries: Vec<CertificateEntry<'a>>,
}

impl<'a> CertificateTable<'a> {
    /// Walk the table at `file_offset` (a FILE offset, not an RVA, P14) of `size` bytes.
    ///
    /// `size` 0 means no table and gives `Ok(None)`.
    ///
    /// # Errors
    /// [`Error::Limit`] when `size` exceeds `limits.max_certificate_table` or the entry count exceeds
    /// `limits.max_certificate_entries`; [`Error::Truncated`] when the table is not inside `buf`;
    /// [`Error::Invalid`] when an entry is shorter than its header or the rounded lengths do not sum
    /// to `size` (P22: the table or the Size field is corrupt).
    pub fn parse(
        buf: &'a [u8],
        file_offset: u32,
        size: u32,
        limits: &Limits,
    ) -> Result<Option<CertificateTable<'a>>> {
        if size == 0 {
            return Ok(None);
        }
        if size > limits.max_certificate_table {
            return Err(Error::Limit("certificate table size"));
        }
        let start = u64::from(file_offset);
        let total = u64::from(size);
        // The whole table must lie inside the buffer before anything is walked or reserved.
        bytes::slice(buf, start, total)?;

        // Entries are at least 8 bytes each, so the count never exceeds size / 8; the cap bounds it too.
        let bound = (total / HEADER_LEN).min(u64::from(limits.max_certificate_entries));
        #[allow(clippy::cast_possible_truncation)] // bounded by a u32 cap
        let mut entries = Vec::with_capacity(bound as usize);

        let mut rel: u64 = 0;
        while rel < total {
            if total - rel < HEADER_LEN {
                return Err(Error::Invalid("certificate table size mismatch"));
            }
            if entries.len() as u64 >= u64::from(limits.max_certificate_entries) {
                return Err(Error::Limit("certificate entry count"));
            }
            let at = start + rel; // both are below 2^32 + 2^32, no overflow
            let length = bytes::u32_at(buf, at)?;
            if u64::from(length) < HEADER_LEN {
                return Err(Error::Invalid("certificate length below the 8-byte header"));
            }
            // Round up to a multiple of 8 in u64 (P21); the padding is inside dwLength, so the
            // rounded step is what the sum uses (P22).
            let step = (u64::from(length) + 7) & !7;
            if step > total - rel {
                return Err(Error::Invalid("certificate table size mismatch"));
            }
            let revision = bytes::u16_at(buf, at + 4)?;
            let certificate_type = bytes::u16_at(buf, at + 6)?;
            let blob = bytes::slice(buf, at + HEADER_LEN, u64::from(length) - HEADER_LEN)?;
            entries.push(CertificateEntry {
                revision,
                certificate_type,
                blob,
                entry_offset: at,
                length,
            });
            rel += step;
        }
        Ok(Some(CertificateTable {
            start,
            size,
            entries,
        }))
    }

    /// File offset of the first entry.
    #[must_use]
    pub fn start(&self) -> u64 {
        self.start
    }

    /// The directory Size, which the rounded entry lengths sum to.
    #[must_use]
    pub fn size(&self) -> u32 {
        self.size
    }

    /// File offset one past the table.
    #[must_use]
    pub fn end(&self) -> u64 {
        self.start + u64::from(self.size)
    }

    /// The entries, in file order.
    #[must_use]
    pub fn entries(&self) -> &[CertificateEntry<'a>] {
        &self.entries
    }

    /// Number of entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when there are no entries (cannot happen for a parsed non-empty table).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Refuse a table that overlaps any of `forbidden` (the header span and each section's non-empty
    /// raw range, P18). Zero-length ranges overlap nothing. A table that is not last in the file is
    /// accepted (C4 is unverified); see [`CertificateTable::is_at_end_of`].
    ///
    /// # Errors
    /// [`Error::Invalid`] when the table overlaps a forbidden range.
    pub fn check_placement(&self, forbidden: &[Range<u64>]) -> Result<()> {
        let (a, b) = (self.start, self.end());
        for r in forbidden {
            if r.start < r.end && r.start < b && a < r.end {
                return Err(Error::Invalid(
                    "certificate table overlaps the headers or a section",
                ));
            }
        }
        Ok(())
    }

    /// True when the table ends exactly at the end of a file of `buf_len` bytes.
    #[must_use]
    pub fn is_at_end_of(&self, buf_len: usize) -> bool {
        self.end() == buf_len as u64
    }
}
