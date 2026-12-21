//! Path tables (ECMA-119 7.9, 10.4): read the records and check them against the directory tree.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use core::cmp::Ordering;

use crate::{ByteSource, DirRecord, Error, Iso, SECTOR_SIZE};

/// Local policy, not in the text: the largest path table this reader will load (16 MiB).
pub const MAX_PATH_TABLE_BYTES: u32 = 16 * 1024 * 1024;
/// A parent directory number is a 16-bit number (10.4.5), so a table has at most this many records.
pub const MAX_PATH_RECORDS: usize = 65_535;
/// Local policy, not in the text: most directory bytes [`Iso::check_path_tables`] reads while it walks
/// the tree (64 MiB), so overlapping directories cannot make it read without end.
pub const MAX_TREE_BYTES: u64 = 64 * 1024 * 1024;

/// Which path table of a volume (9.4.15 to 9.4.18): type L (numbers least significant byte first) or
/// type M (most significant byte first), required or optional occurrence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathTableOccurrence {
    /// The type L path table (BP 141 to 144).
    L,
    /// The optional type L path table (BP 145 to 148).
    LOptional,
    /// The type M path table (BP 149 to 152).
    M,
    /// The optional type M path table (BP 153 to 156).
    MOptional,
}

impl PathTableOccurrence {
    const fn is_big_endian(self) -> bool {
        matches!(self, Self::M | Self::MOptional)
    }
}

/// One path table record (10.4, Table 11).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathRecord {
    /// The directory identifier (BP 9 to 8 + `LEN_DI`), raw: the single byte 0x00 for the root.
    pub identifier: Vec<u8>,
    /// Extended attribute record length in blocks (BP 2).
    pub extended_attribute_len: u8,
    /// Logical block number of the first block of the directory's extent (BP 3 to 6).
    pub extent: u32,
    /// The directory number of the parent directory (BP 7 to 8): the number, from 1, of its record.
    pub parent: u16,
}

/// What differs between a path table and the directory tree (or another path table).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PathMismatchKind {
    /// The table has a different number of records than the tree has directories.
    Count {
        /// Records in the table.
        table: usize,
        /// Directories found by walking the tree.
        tree: usize,
    },
    /// The record's extent is not that of any directory of the tree.
    NotInTree,
    /// An earlier record names the same extent.
    DuplicateExtent,
    /// A directory of the tree has no record in the table.
    MissingFromTable {
        /// The directory's extent.
        extent: u32,
    },
    /// The parent directory number is not the number of the record of the directory's parent.
    Parent,
    /// The identifier is not the one of the directory's record in its parent (0x00 for the root).
    Identifier,
    /// The extended attribute record length is not the one of the directory's record.
    ExtendedAttributeLen,
    /// The record is not after the one before it in the order of 7.9.2 (level, parent number,
    /// identifier padded with (20)).
    Order,
    /// The record differs from the same-numbered record of the table it must be identical to (7.9.3):
    /// the type M table against the type L one, an optional table against its required one.
    NotIdentical,
}

/// One disagreement, reported and never repaired.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathMismatch {
    /// The table that disagrees.
    pub table: PathTableOccurrence,
    /// The record number (from 1) it concerns; 0 when no record of the table does.
    pub record: u16,
    /// What differs.
    pub kind: PathMismatchKind,
}

/// A directory found by walking the tree.
struct TreeDir {
    parent: u32,
    identifier: Vec<u8>,
    extended_attribute_len: u8,
}

/// Parse a path table of `bytes` (10.4.1); `big_endian` for type M (7.9.3).
fn parse_table(bytes: &[u8], big_endian: bool) -> Result<Vec<PathRecord>, Error> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < bytes.len() {
        let rest = &bytes[pos..];
        if rest.len() < 8 {
            return Err(Error::BadRecord("path table record runs past the table"));
        }
        let id_len = usize::from(rest[0]);
        if id_len == 0 {
            return Err(Error::BadRecord("path table record has no identifier"));
        }
        // 10.4.7: a padding byte follows the identifier when LEN_DI is odd.
        let total = 8 + id_len + id_len % 2;
        if total > rest.len() {
            return Err(Error::BadRecord("path table record runs past the table"));
        }
        let (extent, parent) = ([rest[2], rest[3], rest[4], rest[5]], [rest[6], rest[7]]);
        let (extent, parent) = if big_endian {
            (u32::from_be_bytes(extent), u16::from_be_bytes(parent))
        } else {
            (u32::from_le_bytes(extent), u16::from_le_bytes(parent))
        };
        if out.len() == MAX_PATH_RECORDS {
            return Err(Error::TooLarge);
        }
        out.push(PathRecord {
            identifier: rest[8..8 + id_len].to_vec(),
            extended_attribute_len: rest[1],
            extent,
            parent,
        });
        pos += total;
    }
    Ok(out)
}

/// Compare directory identifiers as 7.9.2 says: the shorter is padded on the right with filler (20).
fn cmp_identifiers(a: &[u8], b: &[u8]) -> Ordering {
    for i in 0..a.len().max(b.len()) {
        let x = a.get(i).copied().unwrap_or(b' ');
        let y = b.get(i).copied().unwrap_or(b' ');
        match x.cmp(&y) {
            Ordering::Equal => {}
            other => return other,
        }
    }
    Ordering::Equal
}

/// The record number (from 1) of the record at index `i`.
fn number(i: usize) -> u16 {
    u16::try_from(i + 1).unwrap_or(u16::MAX)
}

/// 7.9.2: levels of the records, from the table's own parent numbers (`None` when a record's parent
/// is not an earlier record).
fn levels(records: &[PathRecord]) -> Vec<Option<u32>> {
    let mut levels: Vec<Option<u32>> = Vec::with_capacity(records.len());
    for (i, r) in records.iter().enumerate() {
        let level = if i == 0 {
            Some(1)
        } else {
            usize::from(r.parent)
                .checked_sub(1)
                .filter(|&p| p < i)
                .and_then(|p| levels[p])
                .map(|l| l + 1)
        };
        levels.push(level);
    }
    levels
}

fn check_order(table: PathTableOccurrence, records: &[PathRecord], out: &mut Vec<PathMismatch>) {
    let levels = levels(records);
    for i in 1..records.len() {
        let (Some(a), Some(b)) = (levels[i - 1], levels[i]) else {
            continue;
        };
        let (x, y) = (&records[i - 1], &records[i]);
        let ordered = a
            .cmp(&b)
            .then(x.parent.cmp(&y.parent))
            .then_with(|| cmp_identifiers(&x.identifier, &y.identifier))
            == Ordering::Less;
        if !ordered {
            out.push(PathMismatch {
                table,
                record: number(i),
                kind: PathMismatchKind::Order,
            });
        }
    }
}

fn compare_tree(
    table: PathTableOccurrence,
    records: &[PathRecord],
    tree: &BTreeMap<u32, TreeDir>,
    out: &mut Vec<PathMismatch>,
) {
    let mut add = |record: u16, kind| {
        out.push(PathMismatch {
            table,
            record,
            kind,
        });
    };
    if records.len() != tree.len() {
        add(
            0,
            PathMismatchKind::Count {
                table: records.len(),
                tree: tree.len(),
            },
        );
    }
    // The first record that names each extent.
    let mut numbers: BTreeMap<u32, u16> = BTreeMap::new();
    for (i, r) in records.iter().enumerate() {
        numbers.entry(r.extent).or_insert(number(i));
    }
    for (i, r) in records.iter().enumerate() {
        let n = number(i);
        if numbers.get(&r.extent) != Some(&n) {
            add(n, PathMismatchKind::DuplicateExtent);
            continue;
        }
        let Some(dir) = tree.get(&r.extent) else {
            add(n, PathMismatchKind::NotInTree);
            continue;
        };
        if numbers.get(&dir.parent) != Some(&r.parent) {
            add(n, PathMismatchKind::Parent);
        }
        if r.identifier != dir.identifier {
            add(n, PathMismatchKind::Identifier);
        }
        if r.extended_attribute_len != dir.extended_attribute_len {
            add(n, PathMismatchKind::ExtendedAttributeLen);
        }
    }
    for &extent in tree.keys() {
        if !numbers.contains_key(&extent) {
            add(0, PathMismatchKind::MissingFromTable { extent });
        }
    }
}

fn compare_tables(
    table: PathTableOccurrence,
    records: &[PathRecord],
    reference: &[PathRecord],
    out: &mut Vec<PathMismatch>,
) {
    let first = records
        .iter()
        .zip(reference)
        .position(|(a, b)| a != b)
        .or_else(|| (records.len() != reference.len()).then(|| records.len().min(reference.len())));
    if let Some(i) = first {
        out.push(PathMismatch {
            table,
            record: number(i),
            kind: PathMismatchKind::NotIdentical,
        });
    }
}

impl<S: ByteSource> Iso<S> {
    /// Read one path table of the primary volume descriptor's group: its records, in recorded order
    /// (7.9.2), numbered from 1 by position. Numbers are read least significant byte first for type L
    /// and most significant first for type M (7.9.3). `None` when an optional occurrence is recorded
    /// with location 0 (9.4.16, 9.4.18). The table is not checked against anything: a record whose
    /// parent number or extent is nonsense is returned as recorded; see
    /// [`check_path_tables`](Self::check_path_tables).
    ///
    /// # Errors
    ///
    /// [`Error::TooLarge`] for a table over [`MAX_PATH_TABLE_BYTES`] or over [`MAX_PATH_RECORDS`]
    /// records, [`Error::OutOfVolume`] when it leaves the volume space, [`Error::Truncated`] when it
    /// leaves the source (the table is read a sector at a time, so a lying size allocates only what the
    /// source delivers), [`Error::BadRecord`] for a record that is empty-named or runs past the table.
    pub fn path_table(&self, which: PathTableOccurrence) -> Result<Option<Vec<PathRecord>>, Error> {
        let p = self.primary();
        let block = match which {
            PathTableOccurrence::L => p.path_table_l,
            PathTableOccurrence::LOptional => p.path_table_l_optional,
            PathTableOccurrence::M => p.path_table_m,
            PathTableOccurrence::MOptional => p.path_table_m_optional,
        };
        let optional = matches!(
            which,
            PathTableOccurrence::LOptional | PathTableOccurrence::MOptional
        );
        if optional && block == 0 {
            return Ok(None);
        }
        let size = p.path_table_size;
        if size > MAX_PATH_TABLE_BYTES {
            return Err(Error::TooLarge);
        }
        let unit = u64::from(p.logical_block_size);
        let start = u64::from(block) * unit;
        let end = start + u64::from(size);
        if end > u64::from(p.volume_space_size) * unit {
            return Err(Error::OutOfVolume);
        }
        let mut bytes = Vec::new();
        let mut chunk = [0u8; SECTOR_SIZE as usize];
        let mut at = start;
        while at < end {
            let n = usize::try_from(end - at).map_or(chunk.len(), |rest| rest.min(chunk.len()));
            self.read_sector_at(0, at, &mut chunk[..n])?;
            bytes.extend_from_slice(&chunk[..n]);
            at += n as u64;
        }
        parse_table(&bytes, which.is_big_endian()).map(Some)
    }

    /// Walk the directory tree breadth first: every directory once, by extent.
    fn tree_directories(&self) -> Result<BTreeMap<u32, TreeDir>, Error> {
        let root = self.root();
        let mut found = BTreeMap::new();
        found.insert(
            root.extent,
            TreeDir {
                parent: root.extent,
                identifier: alloc::vec![0],
                extended_attribute_len: root.extended_attribute_len,
            },
        );
        let mut queue: VecDeque<DirRecord> = VecDeque::new();
        queue.push_back(root.clone());
        let mut bytes = 0u64;
        while let Some(dir) = queue.pop_front() {
            bytes += u64::from(dir.data_len);
            if bytes > MAX_TREE_BYTES {
                return Err(Error::TooLarge);
            }
            for r in self.read_dir(&dir)? {
                if r.is_self() || r.is_parent() || !r.is_directory() {
                    continue;
                }
                if found.contains_key(&r.extent) {
                    continue;
                }
                if found.len() >= MAX_PATH_RECORDS {
                    return Err(Error::TooLarge);
                }
                found.insert(
                    r.extent,
                    TreeDir {
                        parent: dir.extent,
                        identifier: r.identifier.clone(),
                        extended_attribute_len: r.extended_attribute_len,
                    },
                );
                queue.push_back(r);
            }
        }
        Ok(found)
    }

    /// Check the path tables against the directory tree and against each other, and report every
    /// disagreement; nothing is repaired. The type L and type M tables are each compared with the
    /// directories found by walking the tree from the root (the plain ISO 9660 tree: a directory moved
    /// by Rock Ridge sits where it was recorded): same count, same extents, each record's parent number
    /// naming the record of the directory's parent, identifier and extended attribute length equal to
    /// the directory record's, and records in the order of 7.9.2. The type M table must equal the type L
    /// one, and an optional occurrence its required one (7.9.3). An empty vector means they agree.
    ///
    /// # Errors
    ///
    /// Those of [`path_table`](Self::path_table) and [`read_dir`](Self::read_dir), and
    /// [`Error::TooLarge`] when the tree has more than [`MAX_PATH_RECORDS`] directories or its
    /// directories hold more than [`MAX_TREE_BYTES`] bytes.
    pub fn check_path_tables(&self) -> Result<Vec<PathMismatch>, Error> {
        let tree = self.tree_directories()?;
        let mut out = Vec::new();
        let l = self.path_table(PathTableOccurrence::L)?.unwrap_or_default();
        compare_tree(PathTableOccurrence::L, &l, &tree, &mut out);
        check_order(PathTableOccurrence::L, &l, &mut out);
        let m = self.path_table(PathTableOccurrence::M)?.unwrap_or_default();
        compare_tree(PathTableOccurrence::M, &m, &tree, &mut out);
        check_order(PathTableOccurrence::M, &m, &mut out);
        compare_tables(PathTableOccurrence::M, &m, &l, &mut out);
        if let Some(o) = self.path_table(PathTableOccurrence::LOptional)? {
            compare_tables(PathTableOccurrence::LOptional, &o, &l, &mut out);
        }
        if let Some(o) = self.path_table(PathTableOccurrence::MOptional)? {
            compare_tables(PathTableOccurrence::MOptional, &o, &m, &mut out);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(id: &[u8], parent: u16) -> PathRecord {
        PathRecord {
            identifier: id.to_vec(),
            extended_attribute_len: 0,
            extent: 1,
            parent,
        }
    }

    #[test]
    fn identifiers_compare_with_the_shorter_padded_by_a_space() {
        assert_eq!(cmp_identifiers(b"A", b"AB"), Ordering::Less);
        assert_eq!(cmp_identifiers(b"AB", b"A"), Ordering::Greater);
        assert_eq!(cmp_identifiers(b"A", b"A "), Ordering::Equal);
        assert_eq!(cmp_identifiers(b"A", b"A\x1f"), Ordering::Greater);
        assert_eq!(cmp_identifiers(b"A", b"A!"), Ordering::Less);
        assert_eq!(cmp_identifiers(b"B", b"AZ"), Ordering::Greater);
        assert_eq!(cmp_identifiers(b"", b""), Ordering::Equal);
    }

    #[test]
    fn a_table_with_extra_records_is_not_identical() {
        let (a, b) = (rec(b"A", 1), rec(b"B", 1));
        let mut out = Vec::new();
        compare_tables(
            PathTableOccurrence::M,
            core::slice::from_ref(&a),
            core::slice::from_ref(&a),
            &mut out,
        );
        assert_eq!(out, []);
        // The same first record, one more after it: the first record that is not in both.
        compare_tables(
            PathTableOccurrence::M,
            core::slice::from_ref(&a),
            &[a.clone(), b.clone()],
            &mut out,
        );
        compare_tables(PathTableOccurrence::L, &[a.clone(), b], &[a], &mut out);
        let want = |table| PathMismatch {
            table,
            record: 2,
            kind: PathMismatchKind::NotIdentical,
        };
        assert_eq!(
            out,
            [want(PathTableOccurrence::M), want(PathTableOccurrence::L)]
        );
    }

    #[test]
    fn a_record_number_saturates() {
        assert_eq!(number(0), 1);
        assert_eq!(number(65_534), 65_535);
        assert_eq!(number(70_000), u16::MAX);
    }
}
