//! Boot Loader Specification Type #1 entries and boot-counting file names.
//!
//! Source: UAPI group Boot Loader Specification, read raw 2026-12-05 (`docs/sources.md`).
//! A Type #1 entry is a UTF-8 text file; lines are separated by a single newline; lines starting
//! with `#` are comments; the first word of a line is the key, separated by one or more spaces
//! from the value, which is the rest of the line, a literal string.
//!
//! An entry that names a kernel or a unified kernel image is **reported as naming one**; the
//! image itself is not read here (that is `vmlinuxkit`).
//!
//! Where the specification says nothing, a line is read as systemd-boot reads it
//! (`docs/sources.md`):
//!
//! - A carriage return ends a line as a line feed does, so CRLF files read like LF files, and a
//!   bare CR starts a new line.
//! - A tab separates like a space, alone or in a run with spaces.
//! - Spaces and tabs before the key are dropped, so an indented `#` line is a comment.
//! - Empty lines are skipped, and nothing after the first NUL byte is read (the whole file must
//!   still be UTF-8).
//!
//! systemd-boot drops a line with no value. This module keeps it, as a key with an empty value,
//! so that the line is reported.
//!
//! Where systemd-boot differs from what the specification does say, "the rest of the line
//! contains the value, a literal string", the specification is kept:
//!
//! - systemd-boot removes spaces and tabs at the end of a line; here they stay in the value.
//! - systemd-boot removes one pair of `"` or `'` around a value; here the quotes stay.
//!
//! [`compare_entries`] is the order of the specification's "Sorting" section (read raw again
//! 2026-12-12). Readings it takes where the text is open:
//!
//! - An empty `sort-key` counts as not set, as the "Alphanumerical Order" section treats empty and
//!   unspecified strings alike.
//! - An absent `version` is compared as the empty version string; the text says how an absent
//!   `machine-id` compares but not an absent `version`.
//! - "The suffix removed" from the file name is `.conf` or `.efi`. The boot counter is removed
//!   too: the section's last note makes that optional, and systemd-boot removes it.
//! - Names equal after that are ordered by the counters: no counter first, then more tries left,
//!   then fewer tries done. systemd-boot does the same between two counted names. Between a
//!   counted and an uncounted one it calls them equal, which is not transitive with three such
//!   names, so putting the uncounted one first is this module's choice.
//! - A repeated `sort-key`, `machine-id` or `version` counts with its last value, and a line with
//!   no value does not count, as in systemd-boot.
//! - A name is "bad" only when [`parse_boot_count`] reads it: a counter above `i32::MAX`,
//!   systemd-boot's limit, leaves the entry uncounted.
//! - Entries the rules do not tell apart compare equal; a stable sort keeps the caller's order.
//!
//! Where systemd-boot orders differently and the specification is kept (`docs/sources.md`):
//!
//! - It compares the file name lower-cased and **with** its suffix, so it lists `x.conf` above
//!   `x-1.conf` and `x^1.conf`, and `x.efi` above `x.conf`. It also reads the suffix of a counted
//!   name in any case; [`parse_boot_count`] wants `.conf` or `.efi` as written.
//! - It compares `sort-key` and `machine-id` as UTF-16, not as UTF-8 bytes, and drops characters
//!   outside the Basic Multilingual Plane from every value.
//! - It tells an empty `machine-id` from an absent one.
//! - It sorts by the values without trailing spaces, tabs and surrounding quotes, which stay in
//!   a [`SortEntry`]: `sort-key "a"` is not the sort key `a` here. [`version::compare`] mostly
//!   skips those characters, but not behind a `~`: a version `1~` followed by a space is above
//!   `1~`.
//! - Its version order differs as [`version`] describes.
//!
//! It also lists the lower `profile` first among entries of one multi-profile UKI. The sorting
//! rules do not name the profile and [`SortEntry`] has none: pass such entries in profile order.

use crate::{lines, version};
use alloc::vec::Vec;
use core::cmp::{Ordering, Reverse};
/// Why an entry file was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlsError {
    /// The file is not valid UTF-8.
    NotUtf8,
}

/// A parsed Type #1 entry: the `(key, value)` pairs in file order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry<'a> {
    pairs: Vec<(&'a str, &'a str)>,
}

/// What kind of image an entry key names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageKind {
    /// `linux`: a kernel image.
    Linux,
    /// `uki`: a unified kernel image path.
    Uki,
    /// `uki-url`: a unified kernel image URL.
    UkiUrl,
    /// `efi`: an arbitrary EFI program.
    Efi,
}

/// An image an entry names, with the value as written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageRef<'a> {
    /// The key that named it.
    pub kind: ImageKind,
    /// The path or URL as written.
    pub value: &'a str,
}

/// Directory of Type #1 entry files, relative to `$BOOT`.
pub const ENTRIES_DIR: &str = "/loader/entries/";
/// The companion file naming the entries' format.
pub const ENTRIES_SREL: &str = "/loader/entries.srel";
/// The content of [`ENTRIES_SREL`] for Type #1 (followed by a newline, per the specification).
pub const ENTRIES_SREL_CONTENT: &str = "type1";
/// Directory of Type #2 entries (unified kernel images), relative to `$BOOT`.
pub const TYPE2_DIR: &str = "/EFI/Linux/";
/// GPT partition type of the EFI System Partition, as the specification prints it.
pub const ESP_TYPE_GUID: &str = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b";
/// GPT partition type of the extended boot loader (XBOOTLDR) partition, as printed.
pub const XBOOTLDR_TYPE_GUID: &str = "bc13c2ff-59e6-4262-a352-b275fd6f7172";
/// MBR partition type ID of the boot partition.
pub const MBR_BOOT_TYPE: u8 = 0xEA;

fn name_ok(name: &str, suffix: &str) -> bool {
    !name.starts_with('.')
        && name.len() <= 255
        && name.ends_with(suffix)
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'_' | b'.'))
}

/// True when `name` can be a Type #1 entry file: ends in `.conf`, does not start with `.`, only ASCII
/// letters, digits, `+`, `-`, `_` and `.`, at most 255 bytes.
#[must_use]
pub fn is_entry_file_name(name: &str) -> bool {
    name_ok(name, ".conf")
}

/// The same rules for a Type #2 entry file, which ends in `.efi`. The image is `vmlinuxkit`'s.
#[must_use]
pub fn is_type2_file_name(name: &str) -> bool {
    name_ok(name, ".efi")
}

/// Keys the specification names for Type #1 entries.
pub const KNOWN_KEYS: [&str; 15] = [
    "title",
    "version",
    "machine-id",
    "sort-key",
    "linux",
    "initrd",
    "efi",
    "uki",
    "uki-url",
    "options",
    "devicetree",
    "devicetree-overlay",
    "architecture",
    "profile",
    "extra",
];

impl<'a> Entry<'a> {
    /// Parse an entry file.
    ///
    /// # Errors
    ///
    /// [`BlsError::NotUtf8`] when `data` is not UTF-8.
    pub fn parse(data: &'a [u8]) -> Result<Self, BlsError> {
        let text = core::str::from_utf8(data).map_err(|_| BlsError::NotUtf8)?;
        let pairs = lines::lines(text).map(lines::fields).collect();
        Ok(Self { pairs })
    }

    /// Every pair, in file order, unknown keys included.
    #[must_use]
    pub fn pairs(&self) -> &[(&'a str, &'a str)] {
        &self.pairs
    }

    /// The first value of `key`.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&'a str> {
        self.pairs.iter().find(|(k, _)| *k == key).map(|(_, v)| *v)
    }

    /// Every value of `key`, in file order (`initrd`, `options` and `extra` may repeat).
    pub fn all<'s>(&'s self, key: &'s str) -> impl Iterator<Item = &'a str> + 's {
        self.pairs
            .iter()
            .filter(move |(k, _)| *k == key)
            .map(|(_, v)| *v)
    }

    /// Pairs whose key the specification does not name.
    pub fn unknown(&self) -> impl Iterator<Item = (&'a str, &'a str)> + '_ {
        self.pairs
            .iter()
            .copied()
            .filter(|(k, _)| !KNOWN_KEYS.contains(k))
    }

    /// The kernels, unified kernel images and EFI programs this entry names. Nothing is read
    /// from them; a caller wanting a kernel or UKI examined hands it to `vmlinuxkit`.
    #[must_use]
    pub fn images(&self) -> Vec<ImageRef<'a>> {
        self.pairs
            .iter()
            .filter_map(|&(k, v)| {
                let kind = match k {
                    "linux" => ImageKind::Linux,
                    "uki" => ImageKind::Uki,
                    "uki-url" => ImageKind::UkiUrl,
                    "efi" => ImageKind::Efi,
                    _ => return None,
                };
                Some(ImageRef { kind, value: v })
            })
            .collect()
    }
}

/// Boot counting parsed from an entry file name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootCount {
    /// The "tries left" counter.
    pub tries_left: u32,
    /// The "tries done" counter; zero when the name has no second number.
    pub tries_done: u32,
    /// True when the name carried a `-` second number.
    pub has_tries_done: bool,
}

impl BootCount {
    /// An entry with no tries left is "bad"; otherwise it is "indeterminate". An entry without a
    /// counter is not counted at all (`parse_boot_count` returns `None`).
    #[must_use]
    pub fn is_bad(&self) -> bool {
        self.tries_left == 0
    }
}

/// Parse boot counting from a file name such as `entry+3-1.conf`.
///
/// The name must end in `.conf` or `.efi`; immediately before that suffix comes `+` and digits,
/// optionally followed by `-` and digits. Returns `None` when the name does not match, or a
/// counter is above `i32::MAX`: the specification sets no limit and systemd-boot reads no more.
#[must_use]
pub fn parse_boot_count(file_name: &str) -> Option<BootCount> {
    let stem = file_name
        .strip_suffix(".conf")
        .or_else(|| file_name.strip_suffix(".efi"))?;
    let plus = stem.rfind('+')?;
    let counters = &stem[plus + 1..];
    let (left, done) = match counters.split_once('-') {
        Some((l, d)) => (l, Some(d)),
        None => (counters, None),
    };
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if !digits(left) || done.is_some_and(|d| !digits(d)) {
        return None;
    }
    let number = |s: &str| s.parse().ok().filter(|&n: &u32| i32::try_from(n).is_ok());
    Some(BootCount {
        tries_left: number(left)?,
        tries_done: done.map_or(Some(0), number)?,
        has_tries_done: done.is_some(),
    })
}

/// What the sort order looks at in one entry. For a Type #2 entry the caller supplies the values.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SortEntry<'a> {
    /// The entry's file name, suffix and boot counter included.
    pub file_name: &'a str,
    /// The `sort-key` value.
    pub sort_key: Option<&'a str>,
    /// The `machine-id` value.
    pub machine_id: Option<&'a str>,
    /// The `version` value.
    pub version: Option<&'a str>,
}

impl<'a> SortEntry<'a> {
    /// The sort fields of a Type #1 entry; a repeated key counts with its last value, and a
    /// line with no value does not count.
    #[must_use]
    pub fn new(file_name: &'a str, entry: &Entry<'a>) -> Self {
        let last = |key| entry.all(key).filter(|v| !v.is_empty()).last();
        Self {
            file_name,
            sort_key: last("sort-key"),
            machine_id: last("machine-id"),
            version: last("version"),
        }
    }
}

/// The menu order of two entries: [`Ordering::Less`] means `a` is listed before `b`.
///
/// Entries that are not bad come first. Then, when both have a `sort-key`: `sort-key` and
/// `machine-id` increasing by bytes, and `version` decreasing by [`version::compare`]. An entry
/// with a `sort-key` comes before one without. What is still equal is ordered by file name without
/// its suffix and boot counter, decreasing by [`version::compare`], and then by the counters: none
/// first, then more tries left, then fewer tries done.
#[must_use]
pub fn compare_entries(a: &SortEntry<'_>, b: &SortEntry<'_>) -> Ordering {
    let bad = |e: &SortEntry<'_>| parse_boot_count(e.file_name).is_some_and(|c| c.is_bad());
    bad(a)
        .cmp(&bad(b))
        .then_with(|| {
            let key_a = a.sort_key.filter(|k| !k.is_empty());
            let key_b = b.sort_key.filter(|k| !k.is_empty());
            match (key_a, key_b) {
                (Some(x), Some(y)) => x
                    .cmp(y)
                    .then_with(|| a.machine_id.unwrap_or("").cmp(b.machine_id.unwrap_or("")))
                    .then_with(|| {
                        version::compare(b.version.unwrap_or(""), a.version.unwrap_or(""))
                    }),
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => Ordering::Equal,
            }
        })
        .then_with(|| version::compare(stem(b.file_name), stem(a.file_name)))
        .then_with(|| {
            // `None`, no counter, is below any `Some`.
            let counters = |e: &SortEntry<'_>| {
                parse_boot_count(e.file_name).map(|c| (Reverse(c.tries_left), c.tries_done))
            };
            counters(a).cmp(&counters(b))
        })
}

/// The file name without its suffix and, when it is counted, without the boot counter.
fn stem(file_name: &str) -> &str {
    let stem = file_name
        .strip_suffix(".conf")
        .or_else(|| file_name.strip_suffix(".efi"))
        .unwrap_or(file_name);
    match parse_boot_count(file_name) {
        Some(_) => stem.rsplit_once('+').map_or(stem, |(name, _)| name),
        None => stem,
    }
}
