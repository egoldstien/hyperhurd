//! Volume descriptors (ECMA-119 clause 9) and the both-byte-order numbers they use (clause 8).

use alloc::vec::Vec;

use crate::text::{IdentifierField, TextField};
use crate::{ByteSource, DateTime, DirRecord, Error, SECTOR_SIZE};

/// Volume descriptors start at logical sector 16 (7.3, 7.7.2).
pub(crate) const FIRST_DESCRIPTOR_SECTOR: u32 = 16;
/// Local policy, not in the text: most descriptors scanned before giving up on a terminator.
pub(crate) const MAX_DESCRIPTORS: u32 = 64;

/// The kind a volume descriptor type number names (9.1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DescriptorKind {
    /// Type 0, a boot record (9.2).
    Boot,
    /// Type 1, the primary volume descriptor (9.4).
    Primary,
    /// Type 2, a supplementary or an enhanced volume descriptor (9.5); the version tells which.
    Supplementary,
    /// Type 3, a volume partition descriptor (9.6).
    Partition,
    /// Type 255, a volume descriptor set terminator (9.3).
    Terminator,
    /// Types 4 to 254, reserved by the text.
    Reserved(u8),
}

impl DescriptorKind {
    const fn from_type(t: u8) -> Self {
        match t {
            0 => Self::Boot,
            1 => Self::Primary,
            2 => Self::Supplementary,
            3 => Self::Partition,
            255 => Self::Terminator,
            n => Self::Reserved(n),
        }
    }
}

/// One entry of the volume descriptor set, as found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DescriptorInfo {
    /// Logical sector number the descriptor sits in.
    pub sector: u32,
    /// Its kind (BP 1).
    pub kind: DescriptorKind,
    /// Its version (BP 7).
    pub version: u8,
}

/// The primary volume descriptor (9.4), the fields M1 uses. Identifier fields are the raw bytes, space
/// padded as recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrimaryVolume {
    /// System identifier (BP 9 to 40).
    pub system_id: [u8; 32],
    /// Volume identifier (BP 41 to 72).
    pub volume_id: [u8; 32],
    /// Number of logical blocks in the volume space (BP 81 to 88).
    pub volume_space_size: u32,
    /// Assigned volume set size (BP 121 to 124).
    pub volume_set_size: u16,
    /// Volume sequence number (BP 125 to 128).
    pub volume_sequence_number: u16,
    /// Logical block size in bytes (BP 129 to 132): 512, 1 024 or 2 048.
    pub logical_block_size: u16,
    /// Length in bytes of the path table (BP 133 to 140).
    pub path_table_size: u32,
    /// Block of the type L path table (BP 141 to 144).
    pub path_table_l: u32,
    /// Block of the optional type L path table, 0 if none (BP 145 to 148).
    pub path_table_l_optional: u32,
    /// Block of the type M path table (BP 149 to 152).
    pub path_table_m: u32,
    /// Block of the optional type M path table, 0 if none (BP 153 to 156).
    pub path_table_m_optional: u32,
    /// The directory record of the root directory (BP 157 to 190).
    pub root: DirRecord,
    /// File structure version (BP 882), 1 for a primary volume descriptor.
    pub file_structure_version: u8,
    /// Volume set identifier (BP 191 to 318), raw.
    pub volume_set_id: [u8; 128],
    /// Publisher identifier (BP 319 to 446), raw.
    pub publisher_id: [u8; 128],
    /// Data preparer identifier (BP 447 to 574), raw.
    pub data_preparer_id: [u8; 128],
    /// Application identifier (BP 575 to 702), raw.
    pub application_id: [u8; 128],
    /// Copyright file identifier (BP 703 to 739), raw.
    pub copyright_file_id: [u8; 37],
    /// Abstract file identifier (BP 740 to 776), raw.
    pub abstract_file_id: [u8; 37],
    /// Bibliographic file identifier (BP 777 to 813), raw.
    pub bibliographic_file_id: [u8; 37],
    /// Volume creation date and time (BP 814 to 830), the 17 bytes of Table 5 as recorded.
    pub creation_date: [u8; 17],
    /// Volume modification date and time (BP 831 to 847), raw.
    pub modification_date: [u8; 17],
    /// Volume expiration date and time (BP 848 to 864), raw.
    pub expiration_date: [u8; 17],
    /// Volume effective date and time (BP 865 to 881), raw.
    pub effective_date: [u8; 17],
}

impl PrimaryVolume {
    /// The volume creation date and time decoded; `None` when it is not specified. See
    /// [`DateTime::from_volume_bytes`].
    ///
    /// # Errors
    ///
    /// [`Error::BadDateTime`] when the recorded bytes are not a date and time.
    pub fn creation_time(&self) -> Result<Option<DateTime>, Error> {
        DateTime::from_volume_bytes(&self.creation_date)
    }

    /// The volume modification date and time decoded; `None` when it is not specified.
    ///
    /// # Errors
    ///
    /// [`Error::BadDateTime`] when the recorded bytes are not a date and time.
    pub fn modification_time(&self) -> Result<Option<DateTime>, Error> {
        DateTime::from_volume_bytes(&self.modification_date)
    }

    /// The date and time after which the volume may be regarded as obsolete; `None` when it is not
    /// specified, which means it never is (9.4.29).
    ///
    /// # Errors
    ///
    /// [`Error::BadDateTime`] when the recorded bytes are not a date and time.
    pub fn expiration_time(&self) -> Result<Option<DateTime>, Error> {
        DateTime::from_volume_bytes(&self.expiration_date)
    }

    /// The date and time from which the volume may be used; `None` when it is not specified, which
    /// means at once (9.4.30).
    ///
    /// # Errors
    ///
    /// [`Error::BadDateTime`] when the recorded bytes are not a date and time.
    pub fn effective_time(&self) -> Result<Option<DateTime>, Error> {
        DateTime::from_volume_bytes(&self.effective_date)
    }

    /// One of the identifier fields as text, to trim or to check.
    #[must_use]
    pub fn text(&self, field: IdentifierField) -> TextField<'_> {
        let raw: &[u8] = match field {
            IdentifierField::System => &self.system_id,
            IdentifierField::Volume => &self.volume_id,
            IdentifierField::VolumeSet => &self.volume_set_id,
            IdentifierField::Publisher => &self.publisher_id,
            IdentifierField::DataPreparer => &self.data_preparer_id,
            IdentifierField::Application => &self.application_id,
            IdentifierField::Copyright => &self.copyright_file_id,
            IdentifierField::Abstract => &self.abstract_file_id,
            IdentifierField::Bibliographic => &self.bibliographic_file_id,
        };
        TextField::of(raw, field)
    }
}

/// 8.2.4: a 16-bit value recorded least significant byte first, then most significant first.
pub(crate) fn both16(b: &[u8], field: &'static str) -> Result<u16, Error> {
    let (le, be) = (
        u16::from_le_bytes([b[0], b[1]]),
        u16::from_be_bytes([b[2], b[3]]),
    );
    if le == be {
        Ok(le)
    } else {
        Err(Error::BothByteOrder(field))
    }
}

/// 8.3.4: a 32-bit value recorded least significant byte first, then most significant first.
pub(crate) fn both32(b: &[u8], field: &'static str) -> Result<u32, Error> {
    let (le, be) = (
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
    );
    if le == be {
        Ok(le)
    } else {
        Err(Error::BothByteOrder(field))
    }
}

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

fn array<const N: usize>(b: &[u8]) -> [u8; N] {
    let mut a = [0u8; N];
    a.copy_from_slice(b);
    a
}

/// Parse a primary volume descriptor from its 2 048 bytes (the caller checked type 1 and `CD001`).
fn parse_primary(d: &[u8; SECTOR_SIZE as usize]) -> Result<PrimaryVolume, Error> {
    if d[6] != 1 {
        return Err(Error::BadDescriptor("primary descriptor version is not 1"));
    }
    let block = both16(&d[128..132], "logical block size")?;
    if !matches!(block, 512 | 1024 | 2048) {
        return Err(Error::BadBlockSize(u32::from(block)));
    }
    if d[881] != 1 {
        return Err(Error::BadDescriptor("file structure version is not 1"));
    }
    let root = DirRecord::parse(&d[156..190])?.0;
    if root.len != 34 || !root.flags.is_directory() {
        return Err(Error::BadDescriptor(
            "root record is not a 34-byte directory",
        ));
    }
    Ok(PrimaryVolume {
        system_id: array(&d[8..40]),
        volume_id: array(&d[40..72]),
        volume_space_size: both32(&d[80..88], "volume space size")?,
        volume_set_size: both16(&d[120..124], "volume set size")?,
        volume_sequence_number: both16(&d[124..128], "volume sequence number")?,
        logical_block_size: block,
        path_table_size: both32(&d[132..140], "path table size")?,
        path_table_l: le32(&d[140..144]),
        path_table_l_optional: le32(&d[144..148]),
        path_table_m: be32(&d[148..152]),
        path_table_m_optional: be32(&d[152..156]),
        root,
        file_structure_version: d[881],
        volume_set_id: array(&d[190..318]),
        publisher_id: array(&d[318..446]),
        data_preparer_id: array(&d[446..574]),
        application_id: array(&d[574..702]),
        copyright_file_id: array(&d[702..739]),
        abstract_file_id: array(&d[739..776]),
        bibliographic_file_id: array(&d[776..813]),
        creation_date: array(&d[813..830]),
        modification_date: array(&d[830..847]),
        expiration_date: array(&d[847..864]),
        effective_date: array(&d[864..881]),
    })
}

/// Read the volume descriptor set from logical sector 16 to its terminator (7.7.2) and return every
/// descriptor found with the first primary volume descriptor.
pub(crate) fn scan<S: ByteSource + ?Sized>(
    source: &S,
) -> Result<(Vec<DescriptorInfo>, PrimaryVolume), Error> {
    let mut found = Vec::new();
    let mut primary = None;
    let mut sector = [0u8; SECTOR_SIZE as usize];
    for n in FIRST_DESCRIPTOR_SECTOR..FIRST_DESCRIPTOR_SECTOR + MAX_DESCRIPTORS {
        source.read_at(u64::from(n) * u64::from(SECTOR_SIZE), &mut sector)?;
        if &sector[1..6] != b"CD001" {
            return Err(Error::NotIso9660 { sector: n });
        }
        let kind = DescriptorKind::from_type(sector[0]);
        found.push(DescriptorInfo {
            sector: n,
            kind,
            version: sector[6],
        });
        match kind {
            DescriptorKind::Primary if primary.is_none() => primary = Some(parse_primary(&sector)?),
            DescriptorKind::Terminator => {
                return primary.map(|p| (found, p)).ok_or(Error::NoPrimary);
            }
            _ => {}
        }
    }
    Err(Error::NoTerminator)
}
