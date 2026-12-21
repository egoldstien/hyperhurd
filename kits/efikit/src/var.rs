//! Variable attributes, names and the well-known Secure Boot variables (UEFI 2.11 8.2, 3.3, 32.3, 32.7).

use crate::sig::{Database, Signature};
use crate::text::Utf16Str;
use crate::{Error, Guid};

/// `EFI_VARIABLE_*` attribute bits (8.2.1, "Related Definitions"). Unknown bits are kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Attributes(pub u32);

impl Attributes {
    /// `EFI_VARIABLE_NON_VOLATILE`.
    pub const NON_VOLATILE: u32 = 0x0000_0001;
    /// `EFI_VARIABLE_BOOTSERVICE_ACCESS`.
    pub const BOOTSERVICE_ACCESS: u32 = 0x0000_0002;
    /// `EFI_VARIABLE_RUNTIME_ACCESS`.
    pub const RUNTIME_ACCESS: u32 = 0x0000_0004;
    /// `EFI_VARIABLE_HARDWARE_ERROR_RECORD`.
    pub const HARDWARE_ERROR_RECORD: u32 = 0x0000_0008;
    /// `EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS`.
    pub const TIME_BASED_AUTHENTICATED_WRITE_ACCESS: u32 = 0x0000_0020;
    /// `EFI_VARIABLE_APPEND_WRITE`.
    pub const APPEND_WRITE: u32 = 0x0000_0040;
    /// `EFI_VARIABLE_ENHANCED_AUTHENTICATED_ACCESS`.
    pub const ENHANCED_AUTHENTICATED_ACCESS: u32 = 0x0000_0080;
    /// Every bit the text read defines (0x10 is reserved there).
    pub const DEFINED: u32 = 0xef;

    /// Whether all bits of `flag` are set.
    #[must_use]
    pub const fn contains(self, flag: u32) -> bool {
        self.0 & flag == flag
    }

    /// The bits that are reserved or undefined, kept so a caller can report them.
    #[must_use]
    pub const fn unknown_bits(self) -> u32 {
        self.0 & !Self::DEFINED
    }
}

/// A variable name: a null-terminated `CHAR16` string of at least one character (8.2.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VariableName<'a>(Utf16Str<'a>);

impl<'a> VariableName<'a> {
    /// Read a name and return it with the bytes after its terminator.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] without a terminator; [`Error::Invalid`] for an empty name or an unpaired surrogate.
    pub fn parse(buf: &'a [u8]) -> Result<(Self, &'a [u8]), Error> {
        let (s, rest) = Utf16Str::parse_nul_terminated(buf)?;
        if s.is_empty() {
            return Err(Error::Invalid(
                "a variable name needs at least one character",
            ));
        }
        Ok((Self(s), rest))
    }

    /// Wrap an already validated string as a name; `None` when it is empty.
    #[must_use]
    pub const fn new(text: Utf16Str<'a>) -> Option<Self> {
        if text.is_empty() {
            None
        } else {
            Some(Self(text))
        }
    }

    /// The name's text.
    #[must_use]
    pub const fn text(&self) -> Utf16Str<'a> {
        self.0
    }

    /// The name's bytes without the terminator, as the signed digest uses them (8.2.6).
    #[must_use]
    pub const fn bytes(&self) -> &'a [u8] {
        self.0.as_bytes()
    }
}

const fn g(a: u32, b: u16, c: u16, d: [u8; 8]) -> Guid {
    Guid::from_fields(a, b, c, d)
}

/// `EFI_GLOBAL_VARIABLE` (3.3).
pub const EFI_GLOBAL_VARIABLE: Guid = g(
    0x8BE4_DF61,
    0x93CA,
    0x11d2,
    [0xAA, 0x0D, 0x00, 0xE0, 0x98, 0x03, 0x2B, 0x8C],
);
/// `EFI_IMAGE_SECURITY_DATABASE_GUID` (32.7.1): the vendor GUID of `db`, `dbx`, `dbt`, `dbr`.
pub const EFI_IMAGE_SECURITY_DATABASE_GUID: Guid = g(
    0xd719_b2cb,
    0x3d3a,
    0x4596,
    [0xa3, 0xbc, 0xda, 0xd0, 0x0e, 0x67, 0x65, 0x6f],
);
/// `EFI_DEVICE_SECURITY_DATABASE_GUID` (32.7.2), printed there without the inner braces.
pub const EFI_DEVICE_SECURITY_DATABASE_GUID: Guid = g(
    0xb9c2_b4f4,
    0xbf5f,
    0x462d,
    [0x8a, 0xdf, 0xc5, 0xc7, 0x0a, 0xc3, 0x5d, 0xad],
);

/// The Secure Boot variables of 3.3, 32.3 and 32.7 with their vendor GUIDs.
pub const WELL_KNOWN: [(&str, Guid); 20] = [
    ("PK", EFI_GLOBAL_VARIABLE),
    ("KEK", EFI_GLOBAL_VARIABLE),
    ("PKDefault", EFI_GLOBAL_VARIABLE),
    ("KEKDefault", EFI_GLOBAL_VARIABLE),
    ("dbDefault", EFI_GLOBAL_VARIABLE),
    ("dbxDefault", EFI_GLOBAL_VARIABLE),
    ("dbtDefault", EFI_GLOBAL_VARIABLE),
    ("dbrDefault", EFI_GLOBAL_VARIABLE),
    ("devdbDefault", EFI_GLOBAL_VARIABLE),
    ("SetupMode", EFI_GLOBAL_VARIABLE),
    ("SecureBoot", EFI_GLOBAL_VARIABLE),
    ("AuditMode", EFI_GLOBAL_VARIABLE),
    ("DeployedMode", EFI_GLOBAL_VARIABLE),
    ("SignatureSupport", EFI_GLOBAL_VARIABLE),
    ("VendorKeys", EFI_GLOBAL_VARIABLE),
    ("devAuthBoot", EFI_GLOBAL_VARIABLE),
    ("db", EFI_IMAGE_SECURITY_DATABASE_GUID),
    ("dbx", EFI_IMAGE_SECURITY_DATABASE_GUID),
    ("dbt", EFI_IMAGE_SECURITY_DATABASE_GUID),
    ("dbr", EFI_IMAGE_SECURITY_DATABASE_GUID),
];

/// Whether `(name, vendor)` is one of the [`WELL_KNOWN`] variables (`devdb` is separate: see [`is_device_db`]).
#[must_use]
pub fn is_well_known(name: &VariableName<'_>, vendor: Guid) -> bool {
    WELL_KNOWN
        .iter()
        .any(|(n, v)| *v == vendor && name.text().equals(n))
}

/// Whether `(name, vendor)` is `devdb` under the device security database GUID.
#[must_use]
pub fn is_device_db(name: &VariableName<'_>, vendor: Guid) -> bool {
    vendor == EFI_DEVICE_SECURITY_DATABASE_GUID && name.text().equals("devdb")
}

/// The single entry of `PK`: a database with exactly one list holding exactly one entry (32.3.1).
///
/// # Errors
///
/// A list error from [`Database`], or [`Error::Invalid`] when the database is empty or holds more than one entry.
pub fn pk_entry(data: &[u8]) -> Result<Signature<'_>, Error> {
    let mut lists = Database::new(data);
    let list = lists.next().ok_or(Error::Invalid("PK is empty"))??;
    if lists.next().is_some() || list.len() != 1 {
        return Err(Error::Invalid("PK must hold exactly one signature"));
    }
    list.signatures()
        .next()
        .ok_or(Error::Invalid("PK is empty"))
}

/// `SetupMode`, `SecureBoot`, `AuditMode`, `DeployedMode`, `VendorKeys`: one byte, 0 or 1.
///
/// # Errors
///
/// [`Error::Invalid`] for any other length or value (the text read gives only 0 and 1 their meanings).
pub fn flag_byte(data: &[u8]) -> Result<bool, Error> {
    match data {
        [0] => Ok(false),
        [1] => Ok(true),
        _ => Err(Error::Invalid("a mode variable is one byte, 0 or 1")),
    }
}

/// `SignatureSupport`: an array of GUIDs.
///
/// # Errors
///
/// [`Error::Invalid`] when the length is not a multiple of 16.
pub fn signature_support(data: &[u8]) -> Result<impl Iterator<Item = Guid> + '_, Error> {
    if data.len() % 16 != 0 {
        return Err(Error::Invalid(
            "SignatureSupport is an array of 16-byte GUIDs",
        ));
    }
    Ok(data.chunks_exact(16).map(|c| {
        let mut b = [0u8; 16];
        b.copy_from_slice(c);
        Guid::from_bytes(b)
    }))
}
