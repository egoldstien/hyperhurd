//! Rock Ridge (IEEE P1282 draft 1.12): the entries of clause 4.1, parsed from what
//! [`Iso::system_use_entries`](crate::Iso::system_use_entries) returned. Entries of a version other than 1
//! are ignored.

use alloc::vec::Vec;

use crate::volume::both32;
use crate::{DateTime, DirRecord, Error, SystemUseEntry};

/// Local policy, not in the text: the longest alternate name assembled.
pub const MAX_NAME_BYTES: usize = 1024;

/// Local policy, not in the text: the longest symbolic link target assembled.
pub const MAX_LINK_BYTES: usize = 4096;

/// The file type bits of a mode (Table 1).
const TYPE_MASK: u32 = 0o170_000;
const TYPE_LINK: u32 = 0o120_000;
const TYPE_BLOCK: u32 = 0o060_000;
const TYPE_CHARACTER: u32 = 0o020_000;

/// The `PX` entry (4.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PosixAttributes {
    /// `st_mode`, file type and permission bits.
    pub mode: u32,
    /// `st_nlink`.
    pub links: u32,
    /// `st_uid`.
    pub uid: u32,
    /// `st_gid`.
    pub gid: u32,
    /// `st_ino`. `None` for the 36-byte form that real images record, which has no such field.
    pub serial: Option<u32>,
}

/// One time stamp of a `TF` entry, as recorded in one of the two forms of ECMA-119 (10.1.6, 9.4.27.2);
/// [`decode`](Self::decode) turns it into a [`DateTime`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeStamp {
    /// The 7-byte form of a directory record.
    Short([u8; 7]),
    /// The 17-byte form of a volume descriptor.
    Long([u8; 17]),
}

impl TimeStamp {
    /// The time stamp decoded; `None` when the form says the date and time are not specified.
    ///
    /// # Errors
    ///
    /// [`Error::BadDateTime`] when the recorded bytes are not a date and time.
    pub fn decode(&self) -> Result<Option<DateTime>, Error> {
        match self {
            Self::Short(raw) => DateTime::from_recording_bytes(raw),
            Self::Long(raw) => DateTime::from_volume_bytes(raw),
        }
    }
}

/// The time stamps of the `TF` entries (4.1.6), local time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Times {
    /// Creation.
    pub creation: Option<TimeStamp>,
    /// Modification (`st_mtime`).
    pub modification: Option<TimeStamp>,
    /// Last access (`st_atime`).
    pub access: Option<TimeStamp>,
    /// Last attribute change (`st_ctime`).
    pub attributes: Option<TimeStamp>,
    /// Last backup.
    pub backup: Option<TimeStamp>,
    /// Expiration.
    pub expiration: Option<TimeStamp>,
    /// Effective.
    pub effective: Option<TimeStamp>,
}

/// What Rock Ridge records about a file besides its name and link target.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Attributes {
    /// `PX`, if recorded.
    pub posix: Option<PosixAttributes>,
    /// The device number of `PN` (4.1.2), for a character or block device.
    pub device: Option<u64>,
    /// The `TF` time stamps.
    pub times: Times,
}

/// One name of a directory as POSIX sees it: see [`Iso::rock_ridge_dir`](crate::Iso::rock_ridge_dir).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RockRidgeEntry {
    /// The `NM` name, or `None` when the record has none and the ISO identifier is its name.
    pub name: Option<Vec<u8>>,
    /// The record to read the file or directory with.
    pub record: DirRecord,
}

fn version_1(
    entries: &[SystemUseEntry],
    signature: [u8; 2],
) -> impl Iterator<Item = &SystemUseEntry> {
    entries
        .iter()
        .filter(move |e| e.signature == signature && e.version == 1)
}

/// The only entry with this signature, or an error when there are two.
fn single(
    entries: &[SystemUseEntry],
    signature: [u8; 2],
) -> Result<Option<&SystemUseEntry>, Error> {
    let mut found = version_1(entries, signature);
    let first = found.next();
    if found.next().is_some() {
        return Err(Error::BadSystemUse("an entry recorded twice"));
    }
    Ok(first)
}

/// The `index`th both-byte-order number of an entry's data.
fn number(data: &[u8], index: usize) -> Result<u32, Error> {
    let at = index * 8;
    let field = data
        .get(at..at + 8)
        .ok_or(Error::BadSystemUse("entry too short"))?;
    both32(field, "system use number")
}

fn posix(e: &SystemUseEntry) -> Result<PosixAttributes, Error> {
    // 40 data bytes by the draft; 32 in the older form on real images (docs/sources.md).
    if e.data.len() != 40 && e.data.len() != 32 {
        return Err(Error::BadSystemUse("PX entry length"));
    }
    Ok(PosixAttributes {
        mode: number(&e.data, 0)?,
        links: number(&e.data, 1)?,
        uid: number(&e.data, 2)?,
        gid: number(&e.data, 3)?,
        serial: if e.data.len() == 40 {
            Some(number(&e.data, 4)?)
        } else {
            None
        },
    })
}

fn times(entries: &[SystemUseEntry]) -> Result<Times, Error> {
    let mut t = Times::default();
    for e in version_1(entries, *b"TF") {
        let (&flags, mut rest) = e
            .data
            .split_first()
            .ok_or(Error::BadSystemUse("TF entry without flags"))?;
        let long = flags & 0x80 != 0;
        let slots = [
            &mut t.creation,
            &mut t.modification,
            &mut t.access,
            &mut t.attributes,
            &mut t.backup,
            &mut t.expiration,
            &mut t.effective,
        ];
        for (bit, slot) in slots.into_iter().enumerate() {
            if flags & (1 << bit) == 0 {
                continue;
            }
            let short = Error::BadSystemUse("TF entry too short");
            let (stamp, tail) = if long {
                let (s, tail) = rest.split_first_chunk::<17>().ok_or(short)?;
                (TimeStamp::Long(*s), tail)
            } else {
                let (s, tail) = rest.split_first_chunk::<7>().ok_or(short)?;
                (TimeStamp::Short(*s), tail)
            };
            rest = tail;
            if slot.replace(stamp).is_some() {
                return Err(Error::BadSystemUse("a time stamp recorded twice"));
            }
        }
    }
    Ok(t)
}

pub(crate) fn attributes(entries: &[SystemUseEntry]) -> Result<Attributes, Error> {
    let px = single(entries, *b"PX")?.map(posix).transpose()?;
    let is_device = px.is_none_or(|p| matches!(p.mode & TYPE_MASK, TYPE_BLOCK | TYPE_CHARACTER));
    let device = match single(entries, *b"PN")? {
        Some(e) if is_device => {
            if e.data.len() != 16 {
                return Err(Error::BadSystemUse("PN entry length"));
            }
            Some(u64::from(number(&e.data, 0)?) << 32 | u64::from(number(&e.data, 1)?))
        }
        _ => None,
    };
    Ok(Attributes {
        posix: px,
        device,
        times: times(entries)?,
    })
}

/// Join the `SL` entries (4.1.3) into the link target. `None` when the record is not a symbolic link.
pub(crate) fn symlink(entries: &[SystemUseEntry]) -> Result<Option<Vec<u8>>, Error> {
    // "For other file types, this System Use Entry shall be ignored."
    if let Some(e) = single(entries, *b"PX")? {
        if posix(e)?.mode & TYPE_MASK != TYPE_LINK {
            return Ok(None);
        }
    }
    let mut target = Vec::new();
    let mut component = Vec::new();
    let (mut entry_open, mut component_open, mut any) = (false, false, false);
    for e in version_1(entries, *b"SL") {
        let (&flags, mut area) = e
            .data
            .split_first()
            .ok_or(Error::BadSystemUse("SL entry without flags"))?;
        entry_open = flags & CONTINUE != 0;
        while let [bits, len, rest @ ..] = area {
            let (content, tail) = rest
                .split_at_checked(usize::from(*len))
                .ok_or(Error::BadSystemUse("SL component runs past its entry"))?;
            area = tail;
            // Table 3: at most one of bits 0 to 3; bits 1 to 5 carry no content.
            if (bits & 0x0F).count_ones() > 1 {
                return Err(Error::BadSystemUse("SL component flags conflict"));
            }
            let special = bits & 0x3E;
            if special != 0 && (!content.is_empty() || component_open) {
                return Err(Error::BadSystemUse("SL special component with content"));
            }
            match special {
                0 => component.extend_from_slice(content),
                0x02 => component.push(b'.'),
                0x04 => component.extend_from_slice(b".."),
                // The root can only start a target.
                0x08 if !any => {}
                _ => return Err(Error::BadSystemUse("SL component this reader cannot map")),
            }
            if target.len() + component.len() >= MAX_LINK_BYTES {
                return Err(Error::TooLarge);
            }
            component_open = bits & CONTINUE != 0;
            if component_open {
                continue;
            }
            if special == 0x08 {
                target.push(b'/');
            } else {
                if component.is_empty() || component.contains(&b'/') || component.contains(&0) {
                    return Err(Error::BadSystemUse("SL component is empty or has a slash"));
                }
                if !target.is_empty() && !target.ends_with(b"/") {
                    target.push(b'/');
                }
                target.append(&mut component);
            }
            any = true;
        }
        if !area.is_empty() {
            return Err(Error::BadSystemUse("SL component record cut short"));
        }
        if !entry_open {
            break;
        }
    }
    if entry_open || component_open {
        return Err(Error::BadSystemUse("continued link never ends"));
    }
    Ok(any.then_some(target))
}

/// Whether an `RE` entry (4.1.5.3) marks a directory that was moved here.
pub(crate) fn is_relocated(entries: &[SystemUseEntry]) -> bool {
    version_1(entries, *b"RE").next().is_some()
}

/// The block a `CL` or `PL` entry (4.1.5.1, 4.1.5.2) names.
pub(crate) fn link(entries: &[SystemUseEntry], signature: [u8; 2]) -> Result<Option<u32>, Error> {
    match single(entries, signature)? {
        Some(e) if e.data.len() == 8 => number(&e.data, 0).map(Some),
        Some(_) => Err(Error::BadSystemUse("CL or PL entry length")),
        None => Ok(None),
    }
}

const CONTINUE: u8 = 0x01;
/// `CURRENT`, `PARENT` and the implementation-specific bit 5: no name content.
const NOT_A_NAME: u8 = 0x02 | 0x04 | 0x20;

/// Join the `NM` entries of one record. `None` when it records no alternate name.
pub(crate) fn alternate_name(entries: &[SystemUseEntry]) -> Result<Option<Vec<u8>>, Error> {
    let mut name = Vec::new();
    let mut open = false;
    for e in entries {
        if e.signature != *b"NM" || e.version != 1 {
            continue;
        }
        let (&flags, content) = e
            .data
            .split_first()
            .ok_or(Error::BadSystemUse("NM entry without flags"))?;
        if flags & NOT_A_NAME != 0 {
            if open {
                return Err(Error::BadSystemUse("continued name interrupted"));
            }
            return Ok(None);
        }
        if name.len() + content.len() > MAX_NAME_BYTES {
            return Err(Error::TooLarge);
        }
        name.extend_from_slice(content);
        open = flags & CONTINUE != 0;
        if !open {
            // A name is one path component: refusing these keeps a caller's extraction inside its directory.
            if name.is_empty() || name == b"." || name == b".." {
                return Err(Error::BadSystemUse("alternate name is empty or a dot name"));
            }
            if name.contains(&b'/') || name.contains(&0) {
                return Err(Error::BadSystemUse(
                    "alternate name has a slash or a zero byte",
                ));
            }
            return Ok(Some(name));
        }
    }
    if open {
        return Err(Error::BadSystemUse("continued name never ends"));
    }
    Ok(None)
}
