//! The DOS pointer, the PE signature, the COFF file header, the optional header and the data
//! directory table.
//!
//! Every offset below comes from `docs/sources.md`: P1 (pointer at 0x3c), P2 (signature), P3
//! (COFF header), P5 (machine values), P7 to P10 (optional header), P11 (subsystems), P13
//! (data directories). Nothing is taken from memory.

// The doc comments use the specification's field names (ImageBase, FileAlignment, ...) as prose.
#![allow(clippy::doc_markdown, clippy::struct_field_names)]

use alloc::vec::Vec;

use crate::bytes;
use crate::error::{Error, Result};
use crate::limits::Limits;

/// File offset of the pointer to the PE signature (P1).
const LFANEW_OFFSET: u64 = 0x3c;
/// Size of the PE signature `P E 0 0` (P2).
const SIGNATURE_LEN: u64 = 4;
/// The signature bytes (P2).
const SIGNATURE: [u8; 4] = [b'P', b'E', 0, 0];
/// Size of the COFF file header (P3).
const COFF_LEN: u64 = 20;
/// Magic of a PE32 optional header (P7).
const MAGIC_PE32: u16 = 0x10b;
/// Magic of a PE32+ optional header (P7).
const MAGIC_PE32_PLUS: u16 = 0x20b;
/// Fixed part of a PE32 optional header: 28 standard plus 68 Windows-specific bytes (P7, P9).
const FIXED_PE32: u64 = 96;
/// Fixed part of a PE32+ optional header: 24 standard plus 88 Windows-specific bytes (P7, P9).
const FIXED_PE32_PLUS: u64 = 112;
/// Most data directories this crate names (P13: sixteen).
const MAX_DIRECTORIES: usize = 16;
/// Index of the certificate table in the data directories. Derived (P13): the page does not
/// number its entries, this is the fifth in the page's row order.
const CERTIFICATE_INDEX: usize = 4;
/// Size of one data directory entry (P13).
const DIRECTORY_ENTRY_LEN: u64 = 8;
/// Offset of the CheckSum field in the optional header, the same for both layouts (P9).
const CHECKSUM_OFFSET_IN_OPTIONAL: u64 = 64;

/// A soft rule of the format that the image breaks. Reported, never fatal (`opt.alignment`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Violation {
    /// FileAlignment is zero or not a power of two in 512 to 65,536, and is not equal to a
    /// non-zero power-of-two SectionAlignment (P10; real signed drivers use 0x80 for both).
    FileAlignmentOutOfRange,
    /// SectionAlignment is below FileAlignment (P10).
    SectionAlignmentBelowFileAlignment,
    /// ImageBase is not a multiple of 64 K (P10).
    ImageBaseNotMultipleOf64K,
    /// SizeOfImage is not a multiple of SectionAlignment (P10).
    SizeOfImageNotMultipleOfSectionAlignment,
    /// SizeOfHeaders is not a multiple of FileAlignment (P10).
    SizeOfHeadersNotMultipleOfFileAlignment,
    /// Win32VersionValue is not zero (P9: "must be zero").
    Win32VersionValueNotZero,
    /// LoaderFlags is not zero (P9: "must be zero").
    LoaderFlagsNotZero,
    /// A section's raw data starts inside the headers (UPX-packed files signed for Windows do this). The digest
    /// hashes each byte once. Reported by [`Image::parse`](crate::Image::parse).
    SectionOverlapsHeaders,
    /// Two sections' raw ranges overlap (NSIS uninstallers signed for Windows do this). The digest hashes each
    /// byte once. Reported by [`Image::parse`](crate::Image::parse).
    SectionsOverlap,
    /// The certificate directory entry is non-zero but its range lies outside the file (a stale entry, as in
    /// unsigned files whose signature was stripped). [`Image::certificates`](crate::Image::certificates) returns
    /// no table and the digest excludes nothing for it. Reported by [`Image::parse`](crate::Image::parse).
    CertificateTableOutOfRange,
    /// The certificate directory entry's range overlaps the headers or a section's raw data (`cert.placement`).
    /// Handled like [`Violation::CertificateTableOutOfRange`]: no table is returned.
    CertificateTableOverlapsImage,
}

/// One data directory entry: a virtual address (a file offset for the certificate table, P14)
/// and a size (P13).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataDirectory {
    /// The first field: normally an RVA, a file offset for the certificate table.
    pub virtual_address: u32,
    /// The second field: the size in bytes.
    pub size: u32,
}

/// The parsed headers of a PE image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Headers {
    lfanew: u64,
    machine: u16,
    number_of_sections: u16,
    time_date_stamp: u32,
    size_of_optional_header: u16,
    characteristics: u16,
    plus: bool,
    image_base: u64,
    section_alignment: u32,
    file_alignment: u32,
    size_of_image: u32,
    size_of_headers: u32,
    checksum: u32,
    subsystem: u16,
    dll_characteristics: u16,
    number_of_rva_and_sizes: u32,
    directories: Vec<DataDirectory>,
    violations: Vec<Violation>,
}

impl Headers {
    /// Read the headers from the start of `buf`.
    ///
    /// The pointer at 0x3c is read as 4 bytes; the page does not state its width (P1, unverified).
    /// The `MZ` magic is **not** checked: the page never states it (P1), so requiring it would
    /// be a rule from memory. The `PE\0\0` signature at the pointer (P2) is the gate. This is a
    /// recorded crate choice (`dos.lfanew`).
    ///
    /// The alignment rules of P10 are reported as [`Violation`]s, not refused (`opt.alignment`);
    /// the sub-rule about the page size is approximated by accepting FileAlignment equal to
    /// SectionAlignment, since the page size is not stated numerically.
    ///
    /// # Errors
    /// [`Error::Truncated`] when a structure leaves the buffer; [`Error::Invalid`] for a wrong
    /// signature, a short optional header or bad alignments; [`Error::Unsupported`] for a Magic
    /// other than PE32 and PE32+; [`Error::Limit`] when NumberOfSections exceeds
    /// `limits.max_sections`.
    #[allow(clippy::too_many_lines)] // one linear read of the fixed layouts of P3, P8, P9
    pub fn parse(buf: &[u8], limits: &Limits) -> Result<Self> {
        let lfanew = u64::from(bytes::u32_at(buf, LFANEW_OFFSET)?);
        let sig = bytes::slice(buf, lfanew, SIGNATURE_LEN)?;
        if sig != SIGNATURE {
            return Err(Error::Invalid("PE signature missing at the DOS pointer"));
        }
        let coff = lfanew + SIGNATURE_LEN;
        let machine = bytes::u16_at(buf, coff)?;
        let number_of_sections = bytes::u16_at(buf, coff + 2)?;
        let time_date_stamp = bytes::u32_at(buf, coff + 4)?;
        let size_of_optional_header = bytes::u16_at(buf, coff + 16)?;
        let characteristics = bytes::u16_at(buf, coff + 18)?;
        if number_of_sections > limits.max_sections {
            return Err(Error::Limit("NumberOfSections above the cap"));
        }

        let opt = coff + COFF_LEN;
        let opt_len = u64::from(size_of_optional_header);
        // The whole optional header must lie inside the buffer (opt.size).
        let region = bytes::slice(buf, opt, opt_len)?;
        if opt_len < 2 {
            return Err(Error::Invalid("optional header too short for a Magic"));
        }
        let magic = bytes::u16_at(region, 0)?;
        let (plus, fixed) = match magic {
            MAGIC_PE32 => (false, FIXED_PE32),
            MAGIC_PE32_PLUS => (true, FIXED_PE32_PLUS),
            _ => return Err(Error::Unsupported("optional header Magic")),
        };
        if opt_len < fixed {
            return Err(Error::Invalid("SizeOfOptionalHeader below the fixed part"));
        }

        // P9: offsets for PE32 / PE32+.
        let image_base = if plus {
            bytes::u64_at(region, 24)?
        } else {
            u64::from(bytes::u32_at(region, 28)?)
        };
        let section_alignment = bytes::u32_at(region, 32)?;
        let file_alignment = bytes::u32_at(region, 36)?;
        let win32_version = bytes::u32_at(region, 52)?;
        let size_of_image = bytes::u32_at(region, 56)?;
        let size_of_headers = bytes::u32_at(region, 60)?;
        let checksum = bytes::u32_at(region, CHECKSUM_OFFSET_IN_OPTIONAL)?;
        let subsystem = bytes::u16_at(region, 68)?;
        let dll_characteristics = bytes::u16_at(region, 70)?;
        let (flags_at, count_at) = if plus { (104, 108) } else { (88, 92) };
        let loader_flags = bytes::u32_at(region, flags_at)?;
        let number_of_rva_and_sizes = bytes::u32_at(region, count_at)?;

        // Alignment rules (P10) are reported, never fatal: nothing in this crate's arithmetic depends
        // on them, and real signed Windows drivers break the 512 minimum with FileAlignment equal to
        // SectionAlignment (0x80), the case P10 allows below the page size.
        let mut violations = Vec::new();
        let file_alignment_ok = (512..=65536).contains(&file_alignment)
            && file_alignment.is_power_of_two()
            || (file_alignment != 0
                && file_alignment.is_power_of_two()
                && file_alignment == section_alignment);
        if !file_alignment_ok {
            violations.push(Violation::FileAlignmentOutOfRange);
        }
        if section_alignment < file_alignment {
            violations.push(Violation::SectionAlignmentBelowFileAlignment);
        }
        if image_base % 0x1_0000 != 0 {
            violations.push(Violation::ImageBaseNotMultipleOf64K);
        }
        if section_alignment != 0 && size_of_image % section_alignment != 0 {
            violations.push(Violation::SizeOfImageNotMultipleOfSectionAlignment);
        }
        if file_alignment != 0 && size_of_headers % file_alignment != 0 {
            violations.push(Violation::SizeOfHeadersNotMultipleOfFileAlignment);
        }
        if win32_version != 0 {
            violations.push(Violation::Win32VersionValueNotZero);
        }
        if loader_flags != 0 {
            violations.push(Violation::LoaderFlagsNotZero);
        }

        // Directory count: never beyond what SizeOfOptionalHeader holds, at most sixteen (P7, P13).
        let room = usize::try_from((opt_len - fixed) / DIRECTORY_ENTRY_LEN).unwrap_or(0);
        let declared = usize::try_from(number_of_rva_and_sizes).unwrap_or(usize::MAX);
        let count = declared.min(room).min(MAX_DIRECTORIES);
        let mut directories = Vec::with_capacity(count);
        for i in 0..count {
            let at = fixed + DIRECTORY_ENTRY_LEN * i as u64;
            directories.push(DataDirectory {
                virtual_address: bytes::u32_at(region, at)?,
                size: bytes::u32_at(region, at + 4)?,
            });
        }

        Ok(Self {
            lfanew,
            machine,
            number_of_sections,
            time_date_stamp,
            size_of_optional_header,
            characteristics,
            plus,
            image_base,
            section_alignment,
            file_alignment,
            size_of_image,
            size_of_headers,
            checksum,
            subsystem,
            dll_characteristics,
            number_of_rva_and_sizes,
            directories,
            violations,
        })
    }

    /// Record a rule break found once the section table has been read.
    pub(crate) fn report(&mut self, v: Violation) {
        self.violations.push(v);
    }

    /// The raw Machine field (P3).
    #[must_use]
    pub fn machine(&self) -> u16 {
        self.machine
    }

    /// The name of the Machine value, for the values of P5 this crate names.
    #[must_use]
    pub fn machine_name(&self) -> Option<&'static str> {
        Some(match self.machine {
            0x0 => "UNKNOWN",
            0x14c => "I386",
            0x8664 => "AMD64",
            0x1c0 => "ARM",
            0x1c4 => "ARMNT",
            0xaa64 => "ARM64",
            0xA641 => "ARM64EC",
            0xA64E => "ARM64X",
            0xebc => "EBC",
            0x200 => "IA64",
            0x1c2 => "THUMB",
            0x5032 => "RISCV32",
            0x5064 => "RISCV64",
            0x5128 => "RISCV128",
            0x6232 => "LOONGARCH32",
            0x6264 => "LOONGARCH64",
            _ => return None,
        })
    }

    /// The raw Characteristics field, every bit kept (P6).
    #[must_use]
    pub fn characteristics(&self) -> u16 {
        self.characteristics
    }

    /// The raw TimeDateStamp of the COFF file header, offset 4 (P3): seconds since the Unix epoch
    /// when the image was created, or, in a reproducible build, a value derived from a hash (P26).
    /// Kept as the raw `u32`; the crate has no clock and does no date arithmetic.
    #[must_use]
    pub fn time_date_stamp(&self) -> u32 {
        self.time_date_stamp
    }

    /// NumberOfSections from the COFF header (P3), already checked against the cap.
    #[must_use]
    pub fn number_of_sections(&self) -> u16 {
        self.number_of_sections
    }

    /// File offset of the first section header: the first byte after the optional header,
    /// computed from SizeOfOptionalHeader (P15).
    #[must_use]
    pub fn section_table_offset(&self) -> u64 {
        self.lfanew + SIGNATURE_LEN + COFF_LEN + u64::from(self.size_of_optional_header)
    }

    /// True for a PE32+ optional header (Magic 0x20b), false for PE32 (P7).
    #[must_use]
    pub fn is_pe32_plus(&self) -> bool {
        self.plus
    }

    /// ImageBase, widened to 64 bits (4 bytes in PE32, 8 in PE32+, P9).
    #[must_use]
    pub fn image_base(&self) -> u64 {
        self.image_base
    }

    /// SectionAlignment (P9); at least FileAlignment.
    #[must_use]
    pub fn section_alignment(&self) -> u32 {
        self.section_alignment
    }

    /// FileAlignment (P9); as stored; see [`Violation::FileAlignmentOutOfRange`] for the rule.
    #[must_use]
    pub fn file_alignment(&self) -> u32 {
        self.file_alignment
    }

    /// SizeOfImage (P9).
    #[must_use]
    pub fn size_of_image(&self) -> u32 {
        self.size_of_image
    }

    /// SizeOfHeaders (P9).
    #[must_use]
    pub fn size_of_headers(&self) -> u32 {
        self.size_of_headers
    }

    /// CheckSum as stored (P9); this crate never computes it.
    #[must_use]
    pub fn checksum(&self) -> u32 {
        self.checksum
    }

    /// File offset of the 4-byte CheckSum field: the optional header start plus 64, the same
    /// for PE32 and PE32+ (P9).
    #[must_use]
    pub fn checksum_offset(&self) -> u64 {
        self.optional_header_offset() + CHECKSUM_OFFSET_IN_OPTIONAL
    }

    /// The raw Subsystem (P9).
    #[must_use]
    pub fn subsystem(&self) -> u16 {
        self.subsystem
    }

    /// The name of the Subsystem for the values of P11; 4, 6, 15 and others are `None`.
    #[must_use]
    pub fn subsystem_name(&self) -> Option<&'static str> {
        Some(match self.subsystem {
            0 => "UNKNOWN",
            1 => "NATIVE",
            2 => "WINDOWS_GUI",
            3 => "WINDOWS_CUI",
            5 => "OS2_CUI",
            7 => "POSIX_CUI",
            8 => "NATIVE_WINDOWS",
            9 => "WINDOWS_CE_GUI",
            10 => "EFI_APPLICATION",
            11 => "EFI_BOOT_SERVICE_DRIVER",
            12 => "EFI_RUNTIME_DRIVER",
            13 => "EFI_ROM",
            14 => "XBOX",
            16 => "WINDOWS_BOOT_APPLICATION",
            _ => return None,
        })
    }

    /// True for Subsystem 10 to 13, the four EFI values the page lists (P11). What firmware
    /// requires of an application is not stated here (the UEFI specification is not found).
    #[must_use]
    pub fn is_efi(&self) -> bool {
        (10..=13).contains(&self.subsystem)
    }

    /// The raw DllCharacteristics (P12).
    #[must_use]
    pub fn dll_characteristics(&self) -> u16 {
        self.dll_characteristics
    }

    /// NumberOfRvaAndSizes as declared in the file, not clamped.
    #[must_use]
    pub fn number_of_rva_and_sizes_declared(&self) -> u32 {
        self.number_of_rva_and_sizes
    }

    /// How many data directories are readable: the declared count clamped to what fits
    /// SizeOfOptionalHeader and to sixteen.
    #[must_use]
    pub fn directory_count(&self) -> usize {
        self.directories.len()
    }

    /// Data directory `index`, or `None` beyond [`Headers::directory_count`] (P13).
    #[must_use]
    pub fn directory(&self, index: usize) -> Option<DataDirectory> {
        self.directories.get(index).copied()
    }

    /// The certificate table entry, directory index 4. The index is derived from the page's row
    /// order (P13), not printed by it. The address is a file offset (P14).
    #[must_use]
    pub fn certificate_directory(&self) -> Option<DataDirectory> {
        self.directory(CERTIFICATE_INDEX)
    }

    /// File offset of the 8-byte directory entry 4: optional header start plus 128 (PE32) or
    /// 144 (PE32+), derived (P13, A10). `None` when fewer than five directories are readable.
    #[must_use]
    pub fn certificate_entry_offset(&self) -> Option<u64> {
        if self.directories.len() <= CERTIFICATE_INDEX {
            return None;
        }
        let fixed = if self.plus {
            FIXED_PE32_PLUS
        } else {
            FIXED_PE32
        };
        Some(self.optional_header_offset() + fixed + DIRECTORY_ENTRY_LEN * CERTIFICATE_INDEX as u64)
    }

    /// The soft rule breaks found, in a fixed order; none is fatal.
    #[must_use]
    pub fn violations(&self) -> &[Violation] {
        &self.violations
    }

    fn optional_header_offset(&self) -> u64 {
        self.lfanew + SIGNATURE_LEN + COFF_LEN
    }
}
