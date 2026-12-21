//! Directories: the root, the entry iterator, lookup by name, path resolution and a bounded
//! tree walk (`fat.root`, `fat.dir.walk`).
//!
//! Layout facts are `docs/sources.md` S19 to S22, S25 to S31. The caps below are this crate's
//! policy except [`MAX_DIR_BYTES`], which S31 fixes. Names are compared case-insensitively over
//! the long and the short name (S29); the comparison is Unicode lower-casing, character by
//! character, of the lossy decoding, a policy choice (D-F5).

use alloc::string::String;
use alloc::vec::Vec;

use crate::chain::Chain;
use crate::dirent::{DirEntry, ENTRY_SIZE, ShortClass, ShortEntry};
use crate::lfn::{Assembler, LongName};
use crate::name::ShortName;
use crate::time::{Timestamp, decode_timestamp};
use crate::volume::{DirRef, Volume};
use crate::{ByteSource, Error, Kind};

/// The largest a directory may be: 65,536 entries of 32 bytes (S31).
pub const MAX_DIR_BYTES: u64 = 65_536 * 32;
/// The deepest directory nesting and the most path components accepted (policy; S28 caps a path at 260 characters).
pub const MAX_DEPTH: usize = 128;
/// The longest path accepted, in bytes (policy).
pub const MAX_PATH_BYTES: usize = 1024;
/// The most entries a single [`Volume::walk`] visits (policy): a work budget against cross-linked trees.
pub const MAX_WALK_ENTRIES: u64 = 1 << 22;

/// One directory entry as a caller sees it: the short entry and, if a valid set preceded it, the long name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The short entry (S20).
    pub short: ShortEntry,
    /// The long name, when a whole valid set with a matching checksum preceded the short entry (S25, S26).
    pub long: Option<LongName>,
    /// First cluster: `hi << 16 | lo` on FAT32, `lo` alone on FAT12 and FAT16 (S20).
    pub first_cluster: u32,
}

impl Entry {
    /// What the entry is (S30).
    #[must_use]
    pub const fn class(&self) -> ShortClass {
        self.short.class()
    }

    /// Whether the entry is a directory.
    #[must_use]
    pub const fn is_directory(&self) -> bool {
        matches!(self.short.class(), ShortClass::Directory)
    }

    /// The file size in bytes (zero for a directory, S22).
    #[must_use]
    pub const fn size(&self) -> u32 {
        self.short.size_bytes()
    }

    /// The display name: the long name when there is one, else the short name with non-ASCII bytes as `_`.
    #[must_use]
    pub fn name(&self) -> String {
        self.long.as_ref().map_or_else(
            || ShortName::from_raw(&self.short.name).to_ascii_lossy(),
            LongName::to_string_lossy,
        )
    }

    /// The short name as bytes in the volume's OEM code page (not decoded, S28).
    #[must_use]
    pub fn short_name_bytes(&self) -> Vec<u8> {
        ShortName::from_raw(&self.short.name).to_vec()
    }

    /// The directory this entry names, when it is one.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the entry is not a directory; [`Error::Corrupt`] when it has no cluster (S22).
    pub fn dir_ref(&self) -> Result<DirRef, Error> {
        if !self.is_directory() {
            return Err(Error::Invalid("not a directory"));
        }
        if self.first_cluster < 2 {
            return Err(Error::Corrupt("directory without a first cluster"));
        }
        Ok(DirRef {
            cluster: self.first_cluster,
            is_root: false,
        })
    }

    /// The last-write time (S23): `None` when the date word is zero, an error when a field is out of range.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for an impossible date or time.
    pub fn modified(&self) -> Result<Option<Timestamp>, Error> {
        decode_timestamp(self.short.wrt_date, self.short.wrt_time, 0)
    }

    /// How well the entry answers to `wanted`, `None` when it does not.
    fn matches(&self, wanted: &str) -> Option<Match> {
        if !matches!(self.class(), ShortClass::File | ShortClass::Directory) {
            return None;
        }
        let long = self.long.as_ref().map(LongName::to_string_lossy);
        let long = long.as_deref();
        let short = ShortName::from_raw(&self.short.name).to_ascii_lossy();
        if long.is_some_and(|l| same_name(l, wanted)) {
            return Some(Match::Exact);
        }
        if same_name(&short, wanted) {
            // A `_` standing in for an OEM byte is not the name on the volume.
            return Some(if self.short.name.is_ascii() {
                Match::Exact
            } else {
                Match::Unmapped
            });
        }
        // S28: outer spaces and trailing periods are ignored.
        let wanted = trim_name(wanted);
        let trimmed = !wanted.is_empty()
            && (long.is_some_and(|l| same_name(trim_name(l), wanted))
                || same_name(trim_name(&short), wanted));
        trimmed.then_some(Match::Trimmed)
    }
}

/// How a name matched, best first.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Match {
    Exact,
    Unmapped,
    Trimmed,
}

/// Case-insensitive equality (S29), folding one character at a time so that nothing depends on the
/// neighbours, with the word-final sigma taken as a sigma.
fn same_name(a: &str, b: &str) -> bool {
    fn folded(name: &str) -> impl Iterator<Item = char> {
        name.chars()
            .flat_map(char::to_lowercase)
            .map(|c| if c == 'ς' { 'σ' } else { c })
    }
    folded(a).eq(folded(b))
}

fn trim_name(name: &str) -> &str {
    name.trim_start_matches(' ').trim_end_matches([' ', '.'])
}

enum Place<'a, S: ByteSource> {
    Fixed {
        offset: u64,
        bytes: u64,
    },
    Chain {
        chain: Chain<'a, S>,
        base: u64,
        within: u64,
        have: bool,
    },
}

/// Iterator over the entries of one directory, in file order. It yields an error at most once and then ends.
pub struct DirIter<'a, S: ByteSource> {
    vol: &'a Volume<S>,
    place: Place<'a, S>,
    slot: u64,
    is_root: bool,
    asm: Assembler,
    done: bool,
}

impl<S: ByteSource> DirIter<'_, S> {
    fn next_slot(&mut self) -> Result<Option<[u8; ENTRY_SIZE]>, Error> {
        // S31: no directory is larger than MAX_DIR_BYTES; hitting that size is only an error if more follows.
        let over = self.slot * ENTRY_SIZE as u64 >= MAX_DIR_BYTES;
        let geo = self.vol.geometry();
        let off = match &mut self.place {
            Place::Fixed { offset, bytes } => {
                let rel = self.slot * ENTRY_SIZE as u64;
                if rel + ENTRY_SIZE as u64 > *bytes {
                    return Ok(None);
                }
                if over {
                    return Err(Error::Limit("directory size"));
                }
                *offset + rel
            }
            Place::Chain {
                chain,
                base,
                within,
                have,
            } => {
                if !*have || *within >= geo.cluster_bytes() {
                    match chain.next() {
                        None => return Ok(None),
                        Some(Err(e)) => return Err(e),
                        Some(Ok(c)) => {
                            *base = geo.cluster_offset(c)?;
                            *within = 0;
                            *have = true;
                        }
                    }
                }
                if over {
                    return Err(Error::Limit("directory size"));
                }
                let o = *base + *within;
                *within += ENTRY_SIZE as u64;
                o
            }
        };
        let mut buf = [0u8; ENTRY_SIZE];
        self.vol.src.read_at(off, &mut buf)?;
        self.slot += 1;
        Ok(Some(buf))
    }

    fn step(&mut self) -> Result<Option<Entry>, Error> {
        loop {
            let index = self.slot;
            let Some(raw) = self.next_slot()? else {
                self.asm.finish();
                return Ok(None);
            };
            let parsed = DirEntry::parse(&raw)?;
            match parsed {
                DirEntry::End => {
                    self.asm.finish();
                    return Ok(None);
                }
                DirEntry::Short(short) => {
                    // S22: `.` and `..` are the first two entries of a non-root directory only.
                    let dot = !self.is_root
                        && ((index == 0 && short.is_dot()) || (index == 1 && short.is_dotdot()));
                    let long = self.asm.feed(&parsed);
                    if dot {
                        continue;
                    }
                    let first_cluster = short.first_cluster(self.vol.geometry().kind);
                    return Ok(Some(Entry {
                        short,
                        long,
                        first_cluster,
                    }));
                }
                DirEntry::Long(_) | DirEntry::Free => {
                    self.asm.feed(&parsed);
                }
            }
        }
    }
}

impl<S: ByteSource> Iterator for DirIter<'_, S> {
    type Item = Result<Entry, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        match self.step() {
            Ok(Some(e)) => Some(Ok(e)),
            Ok(None) => {
                self.done = true;
                None
            }
            Err(e) => {
                self.done = true;
                Some(Err(e))
            }
        }
    }
}

/// One item of a [`Volume::walk`].
#[derive(Clone, Debug)]
pub struct WalkItem<'a> {
    /// Nesting depth, 0 for the root's entries.
    pub depth: usize,
    /// The entry.
    pub entry: &'a Entry,
}

impl<S: ByteSource> Volume<S> {
    /// Iterate the entries of `dir`, volume labels and invalid entries included (see [`Entry::class`]).
    ///
    /// # Errors
    ///
    /// [`Error::Corrupt`] when a non-root directory has no valid first cluster.
    pub fn read_dir(&self, dir: DirRef) -> Result<DirIter<'_, S>, Error> {
        let geo = self.geometry();
        let place = if dir.is_root && geo.kind != Kind::Fat32 {
            Place::Fixed {
                offset: geo.root_dir_offset,
                bytes: geo.root_dir_bytes,
            }
        } else {
            if !geo.is_data_cluster(dir.cluster) {
                return Err(Error::Corrupt("directory first cluster"));
            }
            Place::Chain {
                chain: Chain::new(&self.src, geo, dir.cluster),
                base: 0,
                within: 0,
                have: false,
            }
        };
        Ok(DirIter {
            vol: self,
            place,
            slot: 0,
            is_root: dir.is_root,
            asm: Assembler::new(),
            done: false,
        })
    }

    /// Find `name` in `dir` (case-insensitive over the long and the short name, S29). Leading spaces and
    /// trailing spaces and periods are ignored (S28) when no entry matches the name as given.
    ///
    /// # Errors
    ///
    /// Any error of [`Volume::read_dir`] or of the walk over the directory.
    pub fn lookup(&self, dir: DirRef, name: &str) -> Result<Option<Entry>, Error> {
        let mut best: Option<(Match, Entry)> = None;
        for item in self.read_dir(dir)? {
            let e = match item {
                Ok(e) => e,
                // A weaker match already found stands, whatever is wrong further on.
                Err(err) => return best.map_or(Err(err), |(_, e)| Ok(Some(e))),
            };
            match e.matches(name) {
                Some(Match::Exact) => return Ok(Some(e)),
                Some(rank) if best.as_ref().is_none_or(|(held, _)| rank < *held) => {
                    best = Some((rank, e));
                }
                _ => {}
            }
        }
        Ok(best.map(|(_, e)| e))
    }

    /// Resolve a path from the root. Components are separated by `/` or `\`; empty and `.` components are
    /// skipped; `..` is refused. Returns `None` when a component is missing.
    ///
    /// # Errors
    ///
    /// [`Error::Limit`] for a path over [`MAX_PATH_BYTES`] or [`MAX_DEPTH`] components; [`Error::Invalid`] for `..`
    /// or a component that is not a directory where one is needed.
    pub fn resolve(&self, path: &str) -> Result<Option<Entry>, Error> {
        if path.len() > MAX_PATH_BYTES {
            return Err(Error::Limit("path length"));
        }
        let mut dir = self.root();
        let mut found: Option<Entry> = None;
        let mut count = 0usize;
        for part in path.split(['/', '\\']) {
            if part.is_empty() || part == "." {
                continue;
            }
            if part == ".." {
                return Err(Error::Invalid("path component"));
            }
            count += 1;
            if count > MAX_DEPTH {
                return Err(Error::Limit("path depth"));
            }
            if let Some(prev) = &found {
                dir = prev.dir_ref()?;
            }
            match self.lookup(dir, part)? {
                Some(e) => found = Some(e),
                None => return Ok(None),
            }
        }
        Ok(found)
    }

    /// Walk the whole tree depth first, calling `f` for each entry (volume labels and invalid entries are
    /// skipped). A directory that is already on the current path is a cycle ([`Error::Corrupt`]); nesting over
    /// [`MAX_DEPTH`] or more than [`MAX_WALK_ENTRIES`] entries is [`Error::Limit`]. A walk also reads no more
    /// directory slots, free ones included, than the volume has room for: past that, directories must be
    /// sharing clusters, which is [`Error::Corrupt`].
    ///
    /// # Errors
    ///
    /// The errors above, or whatever `f` returns.
    pub fn walk(&self, f: &mut dyn FnMut(&WalkItem<'_>) -> Result<(), Error>) -> Result<(), Error> {
        self.walk_with_budget(MAX_WALK_ENTRIES, f)
    }

    /// [`Volume::walk`] with the entry budget chosen by the caller instead of [`MAX_WALK_ENTRIES`].
    ///
    /// # Errors
    ///
    /// As [`Volume::walk`]; [`Error::Limit`] once more than `budget` entries have been visited.
    pub fn walk_with_budget(
        &self,
        budget: u64,
        f: &mut dyn FnMut(&WalkItem<'_>) -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.walk_dir_with_budget(self.root(), budget, f)
    }

    /// [`Volume::walk_with_budget`] starting at `dir` instead of the root. Depths count from `dir`'s own entries
    /// (0), and the cycle check and depth cap apply below `dir`.
    ///
    /// # Errors
    ///
    /// As [`Volume::walk`]; [`Error::Corrupt`] when `dir` is not the root and has no valid first cluster.
    pub fn walk_dir_with_budget(
        &self,
        dir: DirRef,
        budget: u64,
        f: &mut dyn FnMut(&WalkItem<'_>) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let mut path = Vec::new();
        path.push(if dir.is_root && self.geometry().kind != Kind::Fat32 {
            0
        } else {
            dir.cluster
        });
        let geo = self.geometry();
        // Directories that share no cluster hold, between them, no more slots than the volume has room for.
        let slots = (u64::from(geo.cluster_count) * geo.cluster_bytes() + geo.root_dir_bytes)
            / ENTRY_SIZE as u64;
        let mut budget = Budget {
            entries: budget,
            slots,
        };
        self.walk_dir(dir, &mut path, &mut budget, f)
    }

    fn walk_dir(
        &self,
        dir: DirRef,
        path: &mut Vec<u32>,
        budget: &mut Budget,
        f: &mut dyn FnMut(&WalkItem<'_>) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let mut entries = self.read_dir(dir)?;
        let mut charged = 0;
        loop {
            let item = entries.next();
            // Skipped slots (free, long-name parts, labels) cost a read like any other.
            budget.slots = budget
                .slots
                .checked_sub(entries.slot - charged)
                .ok_or(Error::Corrupt("directories share clusters"))?;
            charged = entries.slot;
            let Some(item) = item else {
                return Ok(());
            };
            let entry = item?;
            if !matches!(entry.class(), ShortClass::File | ShortClass::Directory) {
                continue;
            }
            budget.entries = budget
                .entries
                .checked_sub(1)
                .ok_or(Error::Limit("entries walked"))?;
            f(&WalkItem {
                depth: path.len() - 1,
                entry: &entry,
            })?;
            if entry.is_directory() {
                let child = entry.dir_ref()?;
                if path.contains(&child.cluster) {
                    return Err(Error::Corrupt("directory cycle"));
                }
                if path.len() > MAX_DEPTH {
                    return Err(Error::Limit("directory depth"));
                }
                path.push(child.cluster);
                self.walk_dir(child, path, budget, f)?;
                path.pop();
            }
        }
    }
}

/// What is left of a walk's work budgets.
struct Budget {
    entries: u64,
    slots: u64,
}
