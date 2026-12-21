//! Supplementary and enhanced volume descriptors (ECMA-119 9.5) and the Joliet tree they can carry
//! (Annex C of the same text).
//!
//! A Joliet tree is read with the same directory reader as the ISO tree ([`Iso::read_dir`]), under the
//! same bounds, from the root record of its own supplementary descriptor. Its identifiers are big-endian
//! UCS-2 (C.4.4). The records of this tree are never searched for System Use Sharing Protocol entries:
//! Annex C.5.3 says that how those protocols are integrated into Joliet is not defined, so this crate
//! does not guess; Rock Ridge names are read from the primary tree only.

use alloc::string::String;
use alloc::vec::Vec;

use crate::volume::{DescriptorKind, both16, both32};
use crate::{ByteSource, DirRecord, Error, Iso, SECTOR_SIZE};

/// Table C.1 (Annex C.4.1): the ISO 2022 escape sequence, without its escape character, that selects
/// UCS-2 level 1, 2 or 3, as recorded in the escape sequences field of the descriptor.
const ESCAPE_LEVEL_1: [u8; 3] = [0x25, 0x2F, 0x40];
const ESCAPE_LEVEL_2: [u8; 3] = [0x25, 0x2F, 0x43];
const ESCAPE_LEVEL_3: [u8; 3] = [0x25, 0x2F, 0x45];

/// The three UCS-2 levels a Joliet escape sequence selects (Table C.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JolietLevel {
    /// `(25)(2F)(40)`.
    Level1,
    /// `(25)(2F)(43)`.
    Level2,
    /// `(25)(2F)(45)`.
    Level3,
}

/// A supplementary (version 1) or enhanced (version 2) volume descriptor, the fields of Table 6 that
/// describe the volume and its directory hierarchy. The identifier and date fields are not decoded here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupplementaryVolume {
    /// Logical sector number the descriptor sits in.
    pub sector: u32,
    /// Descriptor version (BP 7): 1 for a supplementary, 2 for an enhanced volume descriptor (9.5.3).
    pub version: u8,
    /// Volume flags (BP 8). Bit 0 set means an escape sequence that is not registered (9.5.4).
    pub volume_flags: u8,
    /// System identifier (BP 9 to 40), raw; its character set is the one the escape sequences name.
    pub system_id: [u8; 32],
    /// Volume identifier (BP 41 to 72), raw.
    pub volume_id: [u8; 32],
    /// Number of logical blocks in the volume space (BP 81 to 88).
    pub volume_space_size: u32,
    /// Escape sequences (BP 89 to 120), raw, without their escape characters (9.5.7).
    pub escape_sequences: [u8; 32],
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
    /// The directory record of this hierarchy's root directory (BP 157 to 190).
    pub root: DirRecord,
    /// File structure version (BP 882): 1 for a supplementary, 2 for an enhanced descriptor (9.4.31).
    pub file_structure_version: u8,
}

fn array32(b: &[u8]) -> [u8; 32] {
    let mut a = [0u8; 32];
    a.copy_from_slice(b);
    a
}

impl SupplementaryVolume {
    /// Parse a type 2 descriptor from its 2 048 bytes (the caller checked the type and `CD001`).
    fn parse(sector: u32, d: &[u8; SECTOR_SIZE as usize]) -> Result<Self, Error> {
        let version = d[6];
        if !matches!(version, 1 | 2) {
            return Err(Error::BadDescriptor(
                "supplementary descriptor version is not 1 or 2",
            ));
        }
        let block = both16(&d[128..132], "logical block size")?;
        if !matches!(block, 512 | 1024 | 2048) {
            return Err(Error::BadBlockSize(u32::from(block)));
        }
        // 9.4.31: 1 for a supplementary descriptor, 2 for an enhanced one.
        if d[881] != version {
            return Err(Error::BadDescriptor(
                "file structure version does not match the descriptor version",
            ));
        }
        // The field is 34 bytes (9.5.13), so a record that parses from it is at most 34 bytes long.
        let root = DirRecord::parse(&d[156..190])?.0;
        if !root.is_directory() {
            return Err(Error::BadDescriptor("root record is not a directory"));
        }
        let le32 = |at: usize| u32::from_le_bytes([d[at], d[at + 1], d[at + 2], d[at + 3]]);
        let be32 = |at: usize| u32::from_be_bytes([d[at], d[at + 1], d[at + 2], d[at + 3]]);
        Ok(Self {
            sector,
            version,
            volume_flags: d[7],
            system_id: array32(&d[8..40]),
            volume_id: array32(&d[40..72]),
            volume_space_size: both32(&d[80..88], "volume space size")?,
            escape_sequences: array32(&d[88..120]),
            volume_set_size: both16(&d[120..124], "volume set size")?,
            volume_sequence_number: both16(&d[124..128], "volume sequence number")?,
            logical_block_size: block,
            path_table_size: both32(&d[132..140], "path table size")?,
            path_table_l: le32(140),
            path_table_l_optional: le32(144),
            path_table_m: be32(148),
            path_table_m_optional: be32(152),
            root,
            file_structure_version: d[881],
        })
    }

    /// Whether this is an enhanced volume descriptor (version 2) and not a supplementary one (9.5.3).
    #[must_use]
    pub const fn is_enhanced(&self) -> bool {
        self.version == 2
    }

    /// The UCS-2 level the escape sequences select, if they are one of the three of Table C.1. Only the
    /// first escape sequence is looked at: 9.5.7 starts it at the first byte, and the length of a later
    /// one depends on ECMA-35 rules this crate does not read. Only a supplementary descriptor
    /// (version 1) is a Joliet descriptor: Annex B.2 ties Joliet to it, so an enhanced descriptor
    /// with the same bytes returns `None`.
    #[must_use]
    pub fn joliet_level(&self) -> Option<JolietLevel> {
        if self.version != 1 {
            return None;
        }
        let seq = &self.escape_sequences[..3];
        if seq == ESCAPE_LEVEL_1 {
            Some(JolietLevel::Level1)
        } else if seq == ESCAPE_LEVEL_2 {
            Some(JolietLevel::Level2)
        } else if seq == ESCAPE_LEVEL_3 {
            Some(JolietLevel::Level3)
        } else {
            None
        }
    }
}

/// A Joliet tree: the supplementary descriptor that selects UCS-2 and the level it selects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Joliet {
    /// Which of the three UCS-2 levels the escape sequences select.
    pub level: JolietLevel,
    /// The descriptor; its `root` is the root of the Joliet tree.
    pub volume: SupplementaryVolume,
}

impl Joliet {
    /// The root directory record of the Joliet tree.
    #[must_use]
    pub const fn root(&self) -> &DirRecord {
        &self.volume.root
    }
}

/// One entry of a Joliet directory: the record and its identifier decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JolietEntry {
    /// The identifier decoded from big-endian UCS-2. A file name keeps its `;version` as recorded.
    pub name: String,
    /// The directory record.
    pub record: DirRecord,
}

/// Which names a path is matched against, in the order the caller chooses (see [`Iso::lookup_in`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameSpace {
    /// The Rock Ridge names of the primary tree, byte for byte; none where the volume has no SUSP.
    RockRidge,
    /// The Joliet tree, names compared exactly (with or without the `;version` of a file).
    Joliet,
    /// The plain ISO 9660 names of the primary tree, as [`Iso::lookup`] ends up comparing them.
    Iso,
}

/// Decode a Joliet identifier: big-endian UCS-2 (C.4.4), UTF-16 surrogate pairs accepted. The special
/// identifiers 0x00 and 0x01 are one byte (C.4.6) and are not names, so they are errors here; a listing
/// never passes them.
///
/// # Errors
///
/// [`Error::BadRecord`] for an odd number of bytes, an unpaired surrogate, a control character (C.4.5)
/// or `/`, or a name that is `.` or `..`: a name is always one safe path component.
pub fn decode_joliet_name(identifier: &[u8]) -> Result<String, Error> {
    if identifier.len() % 2 != 0 {
        return Err(Error::BadRecord("Joliet identifier has an odd length"));
    }
    let units = identifier
        .chunks_exact(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]));
    let mut name = String::new();
    for c in char::decode_utf16(units) {
        let c = c.map_err(|_| Error::BadRecord("Joliet identifier has an unpaired surrogate"))?;
        if c < ' ' || c == '/' {
            return Err(Error::BadRecord(
                "Joliet identifier has a control character or a slash",
            ));
        }
        name.push(c);
    }
    if name == "." || name == ".." {
        return Err(Error::BadRecord("Joliet identifier is a dot name"));
    }
    Ok(name)
}

/// `NAME;1` to `NAME`: strip a `;` and one or more ASCII digits at the end.
fn without_version(name: &str) -> &str {
    match name.rfind(';') {
        Some(i) if i + 1 < name.len() && name[i + 1..].bytes().all(|b| b.is_ascii_digit()) => {
            &name[..i]
        }
        _ => name,
    }
}

fn components(path: &str) -> Result<Vec<&str>, Error> {
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    if parts.iter().any(|p| *p == "." || *p == "..") {
        return Err(Error::InvalidPath);
    }
    Ok(parts)
}

impl<S: ByteSource> Iso<S> {
    /// Every supplementary and enhanced volume descriptor of the set, in order.
    ///
    /// # Errors
    ///
    /// [`Error::BadDescriptor`] for a version other than 1 or 2, or a file structure version or root
    /// record the text does not allow; [`Error::BothByteOrder`], [`Error::BadBlockSize`] and
    /// [`Error::Truncated`]. One bad descriptor is an error for the whole call.
    pub fn supplementary_volumes(&self) -> Result<Vec<SupplementaryVolume>, Error> {
        let mut out = Vec::new();
        for info in self.descriptors() {
            if info.kind != DescriptorKind::Supplementary {
                continue;
            }
            let mut sector = [0u8; SECTOR_SIZE as usize];
            self.read_sector_at(info.sector, 0, &mut sector)?;
            out.push(SupplementaryVolume::parse(info.sector, &sector)?);
        }
        Ok(out)
    }

    /// The first Joliet tree of the volume, or `None` when no supplementary descriptor selects UCS-2.
    /// Its volume space size and logical block size must equal the primary descriptor's, because the
    /// directory reader checks extents against the primary's.
    ///
    /// # Errors
    ///
    /// Those of [`supplementary_volumes`](Self::supplementary_volumes), and [`Error::BadDescriptor`]
    /// when the Joliet descriptor's volume space size or block size differs from the primary's.
    pub fn joliet(&self) -> Result<Option<Joliet>, Error> {
        for volume in self.supplementary_volumes()? {
            let Some(level) = volume.joliet_level() else {
                continue;
            };
            let primary = self.primary();
            if volume.volume_space_size != primary.volume_space_size
                || volume.logical_block_size != primary.logical_block_size
            {
                return Err(Error::BadDescriptor(
                    "Joliet descriptor and primary descriptor disagree on the volume space",
                ));
            }
            return Ok(Some(Joliet { level, volume }));
        }
        Ok(None)
    }

    /// The entries of a directory of the Joliet tree, without `.` and `..`, with their names decoded.
    ///
    /// # Errors
    ///
    /// Those of [`read_dir`](Self::read_dir) and [`decode_joliet_name`].
    pub fn joliet_dir(&self, dir: &DirRecord) -> Result<Vec<JolietEntry>, Error> {
        let mut out = Vec::new();
        for record in self.read_dir(dir)? {
            if record.is_self() || record.is_parent() {
                continue;
            }
            out.push(JolietEntry {
                name: decode_joliet_name(&record.identifier)?,
                record,
            });
        }
        Ok(out)
    }

    /// Find a file or directory in the Joliet tree by `/`-separated path from its root. Empty components
    /// are skipped; `.` and `..` are refused. A component matches a name exactly (case-sensitive), and a
    /// file also matches without its `;version`. The first match in recorded order wins.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`], [`Error::NotADirectory`] for a non-directory in the middle of the path,
    /// [`Error::InvalidPath`], and anything [`joliet_dir`](Self::joliet_dir) returns.
    pub fn joliet_lookup(&self, joliet: &Joliet, path: &str) -> Result<DirRecord, Error> {
        let mut current = joliet.root().clone();
        for part in components(path)? {
            let found = self.joliet_dir(&current)?.into_iter().find(|e| {
                e.name == part || (!e.record.is_directory() && without_version(&e.name) == part)
            });
            current = found.ok_or(Error::NotFound)?.record;
        }
        Ok(current)
    }

    /// Find a path in the namespaces the caller lists, trying them in that order: the first that has
    /// the path wins and a namespace where it is [`Error::NotFound`] (or that the volume lacks) is
    /// skipped. Any other error stops the search, so a damaged Joliet tree is not silently replaced by
    /// the ISO names. There is no default order; `&[RockRidge, Joliet, Iso]` is the usual preference.
    /// The record returned belongs to the tree that answered.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] when no listed namespace has the path (also for an empty list), and the
    /// first other error a namespace returns.
    pub fn lookup_in(&self, path: &str, order: &[NameSpace]) -> Result<DirRecord, Error> {
        for space in order {
            let found = match space {
                NameSpace::RockRidge => self.lookup_rock_ridge(path),
                NameSpace::Joliet => match self.joliet()? {
                    Some(j) => self.joliet_lookup(&j, path),
                    None => Err(Error::NotFound),
                },
                NameSpace::Iso => self.lookup_iso(path),
            };
            match found {
                Err(Error::NotFound) => {}
                other => return other,
            }
        }
        Err(Error::NotFound)
    }

    fn lookup_rock_ridge(&self, path: &str) -> Result<DirRecord, Error> {
        let mut current = self.root().clone();
        let parts = components(path)?;
        if parts.is_empty() {
            return Ok(current);
        }
        let Some(susp) = self.susp()? else {
            return Err(Error::NotFound);
        };
        for part in parts {
            let found = self
                .rock_ridge_dir(susp, &current)?
                .into_iter()
                .find(|e| e.name.as_deref() == Some(part.as_bytes()));
            current = found.ok_or(Error::NotFound)?.record;
        }
        Ok(current)
    }

    fn lookup_iso(&self, path: &str) -> Result<DirRecord, Error> {
        let mut current = self.root().clone();
        for part in components(path)? {
            let found = self
                .read_dir(&current)?
                .into_iter()
                .find(|r| r.matches_name(part));
            current = found.ok_or(Error::NotFound)?;
        }
        Ok(current)
    }
}
