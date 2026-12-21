//! Read-only, sans-I/O reader for ISO 9660 / ECMA-119 volumes.
//!
//! The crate never opens a file. The caller supplies a [`ByteSource`] (a slice, a memory map, positioned
//! reads, a range request) and the reader asks for exactly the ranges it needs. Hostile input is an
//! error, never a panic: every length, count and location read from the volume is checked against the
//! volume and a cap before it sizes a buffer or a loop. There is no `unsafe` and there are no
//! dependencies.
//!
//! It reads the primary volume descriptor, directory records, a path by name (the Rock Ridge name where the
//! volume records one, else the ISO name), Rock Ridge attributes and links, Joliet names, dates, path tables, the boot
//! record and system area, and bounded file reads. What is not built is listed in `ROADMAP.md`. The El Torito boot catalog is
//! `bootkit`'s: [`Iso::read_sector_at`] hands it the bytes.
//!
//! ```
//! use isokit::Iso;
//!
//! // Not a volume: sector 16 is zeros.
//! let image = vec![0u8; 18 * 2048];
//! assert!(Iso::open(&image[..]).is_err());
//! ```
#![no_std]

extern crate alloc;

mod boot_record;
mod datetime;
mod dir;
mod error;
mod iso;
mod joliet;
mod path_table;
mod rrip;
mod source;
mod susp;
mod sysarea;
mod text;
mod volume;

pub use boot_record::BootRecord;
pub use datetime::DateTime;
pub use dir::{DirRecord, FileFlags, FileSection};
pub use error::Error;
pub use iso::{Iso, MAX_DIR_BYTES};
pub use joliet::decode_joliet_name;
pub use joliet::{Joliet, JolietEntry, JolietLevel, NameSpace, SupplementaryVolume};
pub use path_table::{
    MAX_PATH_RECORDS, MAX_PATH_TABLE_BYTES, MAX_TREE_BYTES, PathMismatch, PathMismatchKind,
    PathRecord, PathTableOccurrence,
};
pub use rrip::{
    Attributes, MAX_LINK_BYTES, MAX_NAME_BYTES, PosixAttributes, RockRidgeEntry, TimeStamp, Times,
};
pub use source::ByteSource;
pub use susp::{MAX_CONTINUATION_BYTES, MAX_CONTINUATIONS, Susp, SystemUseEntry};
pub use sysarea::{SYSTEM_AREA_BYTES, SYSTEM_AREA_SECTORS};
pub use text::{CharacterSet, IdentifierField, TextField};
pub use volume::{DescriptorInfo, DescriptorKind, PrimaryVolume};

/// The logical sector size this reader assumes (ECMA-119 7.1.2: 2 048 or larger; a CD-ROM image is
/// 2 048).
pub const SECTOR_SIZE: u32 = 2048;
