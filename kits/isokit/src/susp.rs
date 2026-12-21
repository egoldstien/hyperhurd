//! System Use Sharing Protocol (IEEE P1281 draft 1.12): the entries of a directory record's system use field.

use alloc::vec::Vec;

use crate::Error;
use crate::volume::both32;

/// Local policy, not in the text: the most continuation areas followed for one directory record.
pub const MAX_CONTINUATIONS: usize = 8;

/// Local policy, not in the text: the most continuation bytes read for one directory record.
pub const MAX_CONTINUATION_BYTES: u32 = 8 * 1024;

/// What the `SP` entry of the root's `.` record says: the volume uses the protocol, and where the entries
/// of each record start (clause 5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Susp {
    /// `LEN_SKP`: bytes to skip in the system use field of every record except the root's `.`.
    pub skip: u8,
    /// Where the `SP` entry itself starts in the root's `.` record: 0, or 14 on a CD-ROM XA disc.
    pub(crate) root_offset: u8,
}

/// One system use entry (clause 4.1), other than the `CE` and `ST` entries that steer the walk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemUseEntry {
    /// The two bytes of the signature word.
    pub signature: [u8; 2],
    /// The entry version.
    pub version: u8,
    /// The data, after the four header bytes.
    pub data: Vec<u8>,
}

/// Where a `CE` entry says the area goes on (clause 5.1).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Continuation {
    pub block: u32,
    pub offset: u32,
    pub len: u32,
}

/// The `SP` entry at the start of the root `.` record's system use field, if there is one.
pub(crate) fn indicator(system_use: &[u8]) -> Option<Susp> {
    [0u8, 14].into_iter().find_map(|at| {
        let e = system_use.get(usize::from(at)..usize::from(at) + 7)?;
        (e[..6] == [b'S', b'P', 7, 1, 0xBE, 0xEF]).then_some(Susp {
            skip: e[6],
            root_offset: at,
        })
    })
}

/// Parse one system use field or continuation area into `out`; returns its `CE`, if it has one.
pub(crate) fn scan(
    area: &[u8],
    out: &mut Vec<SystemUseEntry>,
) -> Result<Option<Continuation>, Error> {
    let mut next = None;
    let mut rest = area;
    // Clause 4: fewer than four bytes cannot hold an entry and are ignored.
    while rest.len() >= 4 {
        let signature = [rest[0], rest[1]];
        let len = usize::from(rest[2]);
        // Local policy: zeros where an entry would start are padding left without an `ST`.
        if signature == [0, 0] && len == 0 {
            break;
        }
        if len < 4 {
            return Err(Error::BadSystemUse("entry shorter than its header"));
        }
        if len > rest.len() {
            return Err(Error::BadSystemUse("entry runs past its area"));
        }
        let (entry, tail) = rest.split_at(len);
        rest = tail;
        match &signature {
            b"ST" => break,
            b"CE" => {
                if len != 28 || entry[3] != 1 {
                    return Err(Error::BadSystemUse("CE entry length or version"));
                }
                if next.is_some() {
                    return Err(Error::BadSystemUse("two CE entries in one area"));
                }
                next = Some(Continuation {
                    block: both32(&entry[4..12], "CE block")?,
                    offset: both32(&entry[12..20], "CE offset")?,
                    len: both32(&entry[20..28], "CE length")?,
                });
            }
            _ => out.push(SystemUseEntry {
                signature,
                version: entry[3],
                data: entry[4..].to_vec(),
            }),
        }
    }
    Ok(next)
}
