//! Boot manager variables, `EFI_LOAD_OPTION` and device paths (UEFI 2.11 3.1, 10.3.1, 10.3.5).
//!
//! The hard drive and file path node layouts and `BootNext`, `BootCurrent`, `Timeout` are **summary-only** facts in
//! `docs/sources.md` and unverified until read verbatim.

use crate::text::Utf16Str;
use crate::var::VariableName;
use crate::{Error, Guid};

/// The load option variable families (3.1.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OptionKind {
    /// `Boot####`.
    Boot,
    /// `Driver####`.
    Driver,
    /// `SysPrep####`.
    SysPrep,
    /// `OsRecovery####`.
    OsRecovery,
    /// `PlatformRecovery####`.
    PlatformRecovery,
}

const PREFIXES: [(&str, OptionKind); 5] = [
    ("Boot", OptionKind::Boot),
    ("Driver", OptionKind::Driver),
    ("SysPrep", OptionKind::SysPrep),
    ("OsRecovery", OptionKind::OsRecovery),
    ("PlatformRecovery", OptionKind::PlatformRecovery),
];

/// Split a name such as `Boot0001` into its family and number. `####` is exactly four of `0-9A-F`; lower case and
/// any other length are `None` (3.1.1).
#[must_use]
pub fn option_name(name: &VariableName<'_>) -> Option<(OptionKind, u16)> {
    let mut chars = name.text().chars();
    // A name longer than 32 characters fills the array with a prefix that cannot be a four-digit option name.
    let all: [Option<char>; 32] = core::array::from_fn(|_| chars.next());
    for (prefix, kind) in PREFIXES {
        let n = prefix.len();
        if !prefix.chars().zip(all.iter()).all(|(p, c)| Some(p) == *c) {
            continue;
        }
        let digits = &all[n..];
        if digits.len() < 4
            || digits[4..].iter().any(Option::is_some)
            || digits[..4].iter().any(Option::is_none)
        {
            continue;
        }
        let mut value = 0u16;
        for c in &digits[..4] {
            let d = c.and_then(|c| match c {
                '0'..='9' => Some(c as u16 - '0' as u16),
                'A'..='F' => Some(c as u16 - 'A' as u16 + 10),
                _ => None,
            })?;
            value = value << 4 | d;
        }
        return Some((kind, value));
    }
    None
}

/// `BootOrder` / `DriverOrder`: an array of `UINT16`.
///
/// # Errors
///
/// [`Error::Invalid`] for an odd length.
pub fn u16_array(data: &[u8]) -> Result<impl Iterator<Item = u16> + '_, Error> {
    if data.len() % 2 != 0 {
        return Err(Error::Invalid("an order variable is an array of UINT16"));
    }
    Ok(data
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]])))
}

/// `BootNext`, `BootCurrent`, `Timeout`: one `UINT16`.
///
/// # Errors
///
/// [`Error::Invalid`] unless the data is exactly two bytes.
pub fn u16_value(data: &[u8]) -> Result<u16, Error> {
    match data {
        [a, b] => Ok(u16::from_le_bytes([*a, *b])),
        _ => Err(Error::Invalid("expected one UINT16")),
    }
}

/// `LOAD_OPTION_*` attribute bits (3.1.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoadAttributes(pub u32);

impl LoadAttributes {
    /// `LOAD_OPTION_ACTIVE`.
    pub const ACTIVE: u32 = 0x1;
    /// `LOAD_OPTION_FORCE_RECONNECT`.
    pub const FORCE_RECONNECT: u32 = 0x2;
    /// `LOAD_OPTION_HIDDEN`.
    pub const HIDDEN: u32 = 0x8;
    /// `LOAD_OPTION_CATEGORY` mask.
    pub const CATEGORY: u32 = 0x1F00;
    /// `LOAD_OPTION_CATEGORY_BOOT`.
    pub const CATEGORY_BOOT: u32 = 0x0000;
    /// `LOAD_OPTION_CATEGORY_APP`.
    pub const CATEGORY_APP: u32 = 0x0100;

    /// The category field; values other than boot and app are reserved and returned as they are.
    #[must_use]
    pub const fn category(self) -> u32 {
        self.0 & Self::CATEGORY
    }

    /// Whether the category is one the text read defines.
    #[must_use]
    pub const fn category_is_defined(self) -> bool {
        matches!(self.category(), Self::CATEGORY_BOOT | Self::CATEGORY_APP)
    }
}

/// A parsed `EFI_LOAD_OPTION`.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct LoadOption<'a> {
    /// `Attributes`.
    pub attributes: LoadAttributes,
    /// `Description`.
    pub description: Utf16Str<'a>,
    /// `FilePathList`: packed device paths, `[0]` the image.
    pub file_path_list: &'a [u8],
    /// `OptionalData`: everything after the file path list.
    pub optional_data: &'a [u8],
}

impl<'a> LoadOption<'a> {
    /// Parse a `Boot####` (or sibling) variable's data.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when the description has no terminator or `FilePathListLength` overruns the buffer.
    pub fn parse(data: &'a [u8]) -> Result<Self, Error> {
        let head = data.get(..6).ok_or(Error::Truncated)?;
        let attributes = u32::from_le_bytes([head[0], head[1], head[2], head[3]]);
        let path_len = usize::from(u16::from_le_bytes([head[4], head[5]]));
        let (description, after) = Utf16Str::parse_nul_terminated(&data[6..])?;
        let file_path_list = after.get(..path_len).ok_or(Error::Truncated)?;
        Ok(Self {
            attributes: LoadAttributes(attributes),
            description,
            file_path_list,
            optional_data: &after[path_len..],
        })
    }
}

/// One device path node: `Type`, `SubType`, and the `Length - 4` bytes after the header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Node<'a> {
    /// `Type`: 1 hardware, 2 ACPI, 3 messaging, 4 media, 5 BIOS boot, 0x7F end.
    pub node_type: u8,
    /// `SubType`.
    pub sub_type: u8,
    /// The node's data.
    pub data: &'a [u8],
}

impl Node<'_> {
    /// An end node (`Type` 0x7F).
    #[must_use]
    pub const fn is_end(&self) -> bool {
        self.node_type == 0x7F
    }
}

/// Iterate the nodes of a device path. The end-entire-path node (0x7F, 0xFF) is yielded last and ends the walk; an
/// end-this-instance node (0x7F, 0x01) is yielded and the walk continues. A length below 4 or past the buffer is one
/// error, after which the walk ends, so it cannot loop.
pub fn device_path(bytes: &[u8]) -> impl Iterator<Item = Result<Node<'_>, Error>> {
    let mut rest = bytes;
    core::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let Some(head) = rest.get(..4) else {
            rest = &[];
            return Some(Err(Error::Truncated));
        };
        let len = usize::from(u16::from_le_bytes([head[2], head[3]]));
        if len < 4 || len > rest.len() {
            rest = &[];
            return Some(Err(Error::Invalid(
                "device path node length is out of range",
            )));
        }
        let node = Node {
            node_type: head[0],
            sub_type: head[1],
            data: &rest[4..len],
        };
        rest = if node.is_end() && node.sub_type == 0xFF {
            &[]
        } else {
            &rest[len..]
        };
        Some(Ok(node))
    })
}

/// A Hard Drive media node (type 4, subtype 1, 42 bytes): **summary-only layout**.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct HardDrive {
    /// `PartitionNumber`.
    pub partition_number: u32,
    /// `PartitionStart` in LBAs.
    pub partition_start: u64,
    /// `PartitionSize` in LBAs.
    pub partition_size: u64,
    /// The 16-byte signature field.
    pub signature: [u8; 16],
    /// Partition format: 1 MBR, 2 GPT.
    pub format: u8,
    /// Signature type: 0 none, 1 MBR, 2 GUID.
    pub signature_type: u8,
}

impl HardDrive {
    /// The GUID signature, when the signature type is 2.
    #[must_use]
    pub fn guid(&self) -> Option<Guid> {
        (self.signature_type == 2).then(|| Guid::from_bytes(self.signature))
    }

    /// Decode a media node; `None` when it is not a hard drive node, an error when it is one of the wrong size.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the node has the wrong length.
    pub fn from_node(node: &Node<'_>) -> Result<Option<Self>, Error> {
        if node.node_type != 4 || node.sub_type != 1 {
            return Ok(None);
        }
        let d: &[u8; 38] = node
            .data
            .try_into()
            .map_err(|_| Error::Invalid("hard drive node is not 42 bytes"))?;
        Ok(Some(Self {
            partition_number: u32::from_le_bytes([d[0], d[1], d[2], d[3]]),
            partition_start: u64::from_le_bytes(d[4..12].try_into().map_err(|_| Error::Truncated)?),
            partition_size: u64::from_le_bytes(d[12..20].try_into().map_err(|_| Error::Truncated)?),
            signature: d[20..36].try_into().map_err(|_| Error::Truncated)?,
            format: d[36],
            signature_type: d[37],
        }))
    }
}

/// The path of a File Path media node (type 4, subtype 4): **summary-only layout**.
///
/// # Errors
///
/// [`Error::Truncated`] without a terminator, [`Error::Invalid`] for an unpaired surrogate.
pub fn file_path<'a>(node: &Node<'a>) -> Result<Option<Utf16Str<'a>>, Error> {
    if node.node_type != 4 || node.sub_type != 4 {
        return Ok(None);
    }
    Utf16Str::parse_nul_terminated(node.data).map(|(s, _)| Some(s))
}
