//! The variable store EDK II-based firmware keeps in a volume's NVRAM area (`VARIABLE_STORE_HEADER` and the
//! variable headers that follow).
//!
//! **Neither UEFI nor PI defines this layout.** It comes from EDK II's `MdeModulePkg/Include/Guid/VariableFormat.h`
//! (master branch, read once through a web fetch on 2026-12-04; commit not recorded). Offsets are the running sum of
//! the field sizes in that header. Where that file is silent (name before data; the 4-byte alignment being relative to
//! the store start) this module says so, and no real NVRAM image has confirmed any of it (`docs/sources.md`).

use crate::sig::EfiTime;
use crate::text::Utf16Str;
use crate::var::Attributes;
use crate::{Error, Guid};

/// Bytes of `VARIABLE_STORE_HEADER`: GUID 16, Size 4, Format 1, State 1, Reserved 2, Reserved1 4.
pub const STORE_HEADER_LEN: usize = 28;
/// Bytes of `VARIABLE_HEADER`.
pub const VARIABLE_HEADER_LEN: usize = 32;
/// Bytes of `AUTHENTICATED_VARIABLE_HEADER` (60 if `EFI_TIME` is 16 bytes, as derived).
pub const AUTH_VARIABLE_HEADER_LEN: usize = 60;
/// `VARIABLE_STORE_FORMATTED`.
pub const STORE_FORMATTED: u8 = 0x5a;
/// `VARIABLE_STORE_HEALTHY`.
pub const STORE_HEALTHY: u8 = 0xfe;
/// `VARIABLE_DATA`: the start ID of a variable header, stored little-endian.
pub const VARIABLE_DATA: u16 = 0x55AA;
/// `VAR_ADDED`: the variable has been completely added.
pub const VAR_ADDED: u8 = 0x3f;
/// `VAR_HEADER_VALID_ONLY`.
pub const VAR_HEADER_VALID_ONLY: u8 = 0x7f;
/// `VAR_DELETED`.
pub const VAR_DELETED: u8 = 0xfd;
/// `VAR_IN_DELETED_TRANSITION`.
pub const VAR_IN_DELETED_TRANSITION: u8 = 0xfe;

/// `EFI_VARIABLE_GUID`: the signature of a store of plain variables.
pub const EFI_VARIABLE_GUID: Guid = Guid::from_fields(
    0xddcf_3616,
    0x3275,
    0x4164,
    [0x98, 0xb6, 0xfe, 0x85, 0x70, 0x7f, 0xfe, 0x7d],
);
/// `EFI_AUTHENTICATED_VARIABLE_GUID`: the signature of a store of authenticated variables.
pub const EFI_AUTHENTICATED_VARIABLE_GUID: Guid = Guid::from_fields(
    0xaaf3_2c78,
    0x947b,
    0x439a,
    [0xa1, 0x80, 0x2e, 0x14, 0x4e, 0xc3, 0x77, 0x92],
);

/// Which header the variables of a store use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum StoreKind {
    /// `VARIABLE_HEADER`.
    Plain,
    /// `AUTHENTICATED_VARIABLE_HEADER`.
    Authenticated,
}

/// A checked `VARIABLE_STORE_HEADER` and the variable area behind it.
#[derive(Clone, Copy, Debug)]
pub struct Store<'a> {
    /// Plain or authenticated.
    pub kind: StoreKind,
    /// Whether `State` is `VARIABLE_STORE_HEALTHY`.
    pub healthy: bool,
    area: &'a [u8],
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

impl<'a> Store<'a> {
    /// Parse the store whose header starts at `buf[0]`.
    ///
    /// `Size` counts the store header but not the volume header; it must be at least the header and fit in `buf`.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] or [`Error::Invalid`] for an unknown signature, a store that is not formatted, or a bad size.
    pub fn parse(buf: &'a [u8]) -> Result<Self, Error> {
        let head = buf.get(..STORE_HEADER_LEN).ok_or(Error::Truncated)?;
        let sig = Guid::from_bytes(head[..16].try_into().map_err(|_| Error::Truncated)?);
        let kind = if sig == EFI_VARIABLE_GUID {
            StoreKind::Plain
        } else if sig == EFI_AUTHENTICATED_VARIABLE_GUID {
            StoreKind::Authenticated
        } else {
            return Err(Error::Invalid("not a variable store signature"));
        };
        let size = usize::try_from(u32_at(head, 16)).map_err(|_| Error::Truncated)?;
        if head[20] != STORE_FORMATTED {
            return Err(Error::Invalid("variable store is not formatted"));
        }
        if size < STORE_HEADER_LEN {
            return Err(Error::Invalid("store Size is smaller than its header"));
        }
        let whole = buf.get(..size).ok_or(Error::Truncated)?;
        Ok(Self {
            kind,
            healthy: head[21] == STORE_HEALTHY,
            area: &whole[STORE_HEADER_LEN..],
        })
    }

    /// The variables, in storage order, including deleted ones. The walk ends at the first position whose start ID is
    /// not `VARIABLE_DATA` (free space). A record whose sizes fit but whose name is unreadable yields one error and the
    /// walk continues with the next; a record whose sizes do not fit yields one error and ends it.
    pub fn variables(&self) -> impl Iterator<Item = Result<Variable<'a>, Error>> + use<'a> {
        let kind = self.kind;
        let area = self.area;
        let mut at = 0usize;
        core::iter::from_fn(move || {
            let head_len = match kind {
                StoreKind::Plain => VARIABLE_HEADER_LEN,
                StoreKind::Authenticated => AUTH_VARIABLE_HEADER_LEN,
            };
            let rest = area.get(at..)?;
            if rest.len() < 2 || u16::from_le_bytes([rest[0], rest[1]]) != VARIABLE_DATA {
                at = area.len();
                return None;
            }
            match read_variable(kind, head_len, rest) {
                Ok((v, used)) => {
                    // `HEADER_ALIGN` rounds up to 4; relative to the store start here (unverified).
                    at = match at.checked_add(used).and_then(|n| n.checked_add(3)) {
                        Some(n) => n & !3,
                        None => area.len(),
                    };
                    Some(Ok(v))
                }
                Err((e, used)) => {
                    // Sizes that fit let the walk go on past the unreadable record; otherwise it ends.
                    at = used
                        .and_then(|used| at.checked_add(used)?.checked_add(3))
                        .map_or(area.len(), |n| n & !3);
                    Some(Err(e))
                }
            }
        })
    }
}

/// `AUTHENTICATED_VARIABLE_HEADER` fields that a plain header lacks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct AuthFields {
    /// `MonotonicCount`.
    pub monotonic_count: u64,
    /// `TimeStamp`.
    pub timestamp: EfiTime,
    /// `PubKeyIndex`.
    pub pub_key_index: u32,
}

/// One variable of a store.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct Variable<'a> {
    /// The raw `State` byte; compare with the `VAR_*` constants.
    pub state: u8,
    /// `Attributes`.
    pub attributes: Attributes,
    /// `VendorGuid`.
    pub vendor: Guid,
    /// The null-terminated name; `NameSize` bytes including the terminator.
    pub name: Utf16Str<'a>,
    /// `DataSize` bytes of data.
    pub data: &'a [u8],
    /// Present in authenticated stores.
    pub auth: Option<AuthFields>,
}

impl Variable<'_> {
    /// Whether `State` is exactly `VAR_ADDED`. Other values are exposed raw: what a partial state means is not read.
    #[must_use]
    pub const fn is_added(&self) -> bool {
        self.state == VAR_ADDED
    }
}

/// A failed record: the error, and the record's length when its sizes fit so the walk can continue.
type BadRecord = (Error, Option<usize>);

fn read_variable(
    kind: StoreKind,
    head_len: usize,
    rest: &[u8],
) -> Result<(Variable<'_>, usize), BadRecord> {
    let end = |e: Error| (e, None);
    let h = rest.get(..head_len).ok_or(end(Error::Truncated))?;
    let (attr_at, size_at, auth) = match kind {
        StoreKind::Plain => (4, 8, None),
        StoreKind::Authenticated => (
            4,
            36,
            Some(AuthFields {
                monotonic_count: u64::from_le_bytes(
                    h[8..16].try_into().map_err(|_| end(Error::Truncated))?,
                ),
                timestamp: EfiTime::from_bytes(
                    h[16..32].try_into().map_err(|_| end(Error::Truncated))?,
                ),
                pub_key_index: u32_at(h, 32),
            }),
        ),
    };
    let name_size = usize::try_from(u32_at(h, size_at)).map_err(|_| end(Error::Truncated))?;
    let data_size = usize::try_from(u32_at(h, size_at + 4)).map_err(|_| end(Error::Truncated))?;
    let name_end = head_len
        .checked_add(name_size)
        .ok_or(end(Error::Truncated))?;
    let data_end = name_end
        .checked_add(data_size)
        .ok_or(end(Error::Truncated))?;
    let name_bytes = rest.get(head_len..name_end).ok_or(end(Error::Truncated))?;
    let data = rest.get(name_end..data_end).ok_or(end(Error::Truncated))?;
    // The sizes fit, so a bad name only spoils this record.
    let skip = |e: Error| (e, Some(data_end));
    let (name, after) = Utf16Str::parse_nul_terminated(name_bytes).map_err(skip)?;
    if !after.is_empty() {
        return Err(skip(Error::Invalid(
            "NameSize extends past the name's terminator",
        )));
    }
    let vendor = Guid::from_bytes(
        h[head_len - 16..head_len]
            .try_into()
            .map_err(|_| end(Error::Truncated))?,
    );
    Ok((
        Variable {
            state: h[2],
            attributes: Attributes(u32_at(h, attr_at)),
            vendor,
            name,
            data,
            auth,
        },
        data_end,
    ))
}

/// Find a store inside a volume: the first 4-byte-aligned offset at or after `from` that parses as a store.
///
/// This is a **heuristic** (the signature is a GUID, so false positives are unlikely, not impossible); the layout
/// between the volume header and the store is not described by the sources read.
#[must_use]
pub fn locate(volume: &[u8], from: usize) -> Option<usize> {
    let mut at = from.checked_add(3)? & !3;
    while volume
        .len()
        .checked_sub(at)
        .is_some_and(|left| left >= STORE_HEADER_LEN)
    {
        if Store::parse(&volume[at..]).is_ok() {
            return Some(at);
        }
        at = at.checked_add(4)?;
    }
    None
}
