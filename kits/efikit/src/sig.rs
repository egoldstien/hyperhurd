//! `EFI_SIGNATURE_LIST` and `EFI_SIGNATURE_DATA` (UEFI 2.11 32.4.1.1), the contents of `PK`, `KEK`, `db`, `dbx`,
//! `dbt` and `dbr`.
//!
//! This module only splits bytes. It never hashes, never verifies a signature and never parses a certificate:
//! an X.509 entry is handed out as its DER bytes (`x509kit` and `pkix` own the rest). Every size is checked
//! against the buffer before it is used to slice, and nothing allocates.
//!
//! The 28-byte list header and the relation `SignatureListSize = 28 + SignatureHeaderSize + n * SignatureSize`
//! are derived from the field list, not printed by the specification (`docs/sources.md`).

use crate::{Error, Guid};

/// Bytes of the fixed part of `EFI_SIGNATURE_LIST`: a GUID and three `UINT32`.
pub const LIST_HEADER_LEN: usize = 28;
/// Bytes of the `SignatureOwner` GUID that starts every `EFI_SIGNATURE_DATA`.
pub const OWNER_LEN: usize = 16;
/// Bytes of an `EFI_TIME`, derived from its field list (`docs/sources.md`).
pub const EFI_TIME_LEN: usize = 16;

/// The signature types whose GUIDs UEFI 2.11 32.4.1.1 defines, or an unknown one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignatureType {
    /// `EFI_CERT_SHA1_GUID`: a 20-byte digest.
    Sha1,
    /// `EFI_CERT_SHA224_GUID`: a 28-byte digest.
    Sha224,
    /// `EFI_CERT_SHA256_GUID`: a 32-byte digest.
    Sha256,
    /// `EFI_CERT_SHA384_GUID`: a 48-byte digest.
    Sha384,
    /// `EFI_CERT_SHA512_GUID`: a 64-byte digest.
    Sha512,
    /// `EFI_CERT_SM3_GUID`: a 32-byte digest.
    Sm3,
    /// `EFI_CERT_RSA2048_GUID`: a 256-byte modulus.
    Rsa2048,
    /// `EFI_CERT_RSA2048_SHA1_GUID`: a 256-byte signature.
    Rsa2048Sha1,
    /// `EFI_CERT_RSA2048_SHA256_GUID`: a 256-byte signature.
    Rsa2048Sha256,
    /// `EFI_CERT_X509_GUID`: one DER certificate, of any size.
    X509,
    /// `EFI_CERT_X509_SHA256_GUID`: `ToBeSignedHash` (32) then `EFI_TIME`.
    X509Sha256,
    /// `EFI_CERT_X509_SHA384_GUID`: `ToBeSignedHash` (48) then `EFI_TIME`.
    X509Sha384,
    /// `EFI_CERT_X509_SHA512_GUID`: `ToBeSignedHash` (64) then `EFI_TIME`.
    X509Sha512,
    /// `EFI_CERT_X509_SM3_GUID`. The text prints a size of 16 + 32, but the structure is a 32-byte hash and an
    /// `EFI_TIME`, which implies 64; the size is therefore not checked.
    X509Sm3,
    /// `EFI_CERT_EXTERNAL_MANAGEMENT_GUID`: a pseudo-signature of one byte.
    ExternalManagement,
    /// Any other type: its header and entries are returned as raw bytes.
    Unknown(Guid),
}

const fn g(a: u32, b: u16, c: u16, d: [u8; 8]) -> Guid {
    Guid::from_fields(a, b, c, d)
}

/// Type, GUID (UEFI 2.11 32.4.1.1, as printed) and the fixed `SignatureSize`, if the type fixes one.
const TABLE: [(SignatureType, Guid, Option<usize>); 14] = [
    (
        SignatureType::Sha256,
        g(
            0xc1c4_1626,
            0x504c,
            0x4092,
            [0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43, 0x28],
        ),
        Some(16 + 32),
    ),
    (
        SignatureType::Rsa2048,
        g(
            0x3c57_66e8,
            0x269c,
            0x4e34,
            [0xaa, 0x14, 0xed, 0x77, 0x6e, 0x85, 0xb3, 0xb6],
        ),
        Some(16 + 256),
    ),
    (
        SignatureType::Rsa2048Sha256,
        g(
            0xe2b3_6190,
            0x879b,
            0x4a3d,
            [0xad, 0x8d, 0xf2, 0xe7, 0xbb, 0xa3, 0x27, 0x84],
        ),
        Some(16 + 256),
    ),
    (
        SignatureType::Sha1,
        g(
            0x826c_a512,
            0xcf10,
            0x4ac9,
            [0xb1, 0x87, 0xbe, 0x01, 0x49, 0x66, 0x31, 0xbd],
        ),
        Some(16 + 20),
    ),
    (
        SignatureType::Rsa2048Sha1,
        g(
            0x67f8_444f,
            0x8743,
            0x48f1,
            [0xa3, 0x28, 0x1e, 0xaa, 0xb8, 0x73, 0x60, 0x80],
        ),
        Some(16 + 256),
    ),
    (
        SignatureType::X509,
        g(
            0xa5c0_59a1,
            0x94e4,
            0x4aa7,
            [0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72],
        ),
        None,
    ),
    (
        SignatureType::Sha224,
        g(
            0x0b6e_5233,
            0xa65c,
            0x44c9,
            [0x94, 0x07, 0xd9, 0xab, 0x83, 0xbf, 0xc8, 0xbd],
        ),
        Some(16 + 28),
    ),
    (
        SignatureType::Sha384,
        g(
            0xff3e_5307,
            0x9fd0,
            0x48c9,
            [0x85, 0xf1, 0x8a, 0xd5, 0x6c, 0x70, 0x1e, 0x01],
        ),
        Some(16 + 48),
    ),
    (
        SignatureType::Sha512,
        g(
            0x093e_0fae,
            0xa6c4,
            0x4f50,
            [0x9f, 0x1b, 0xd4, 0x1e, 0x2b, 0x89, 0xc1, 0x9a],
        ),
        Some(16 + 64),
    ),
    (
        SignatureType::X509Sha256,
        g(
            0x3bd2_a492,
            0x96c0,
            0x4079,
            [0xb4, 0x20, 0xfc, 0xf9, 0x8e, 0xf1, 0x03, 0xed],
        ),
        Some(16 + 32 + EFI_TIME_LEN),
    ),
    (
        SignatureType::X509Sha384,
        g(
            0x7076_876e,
            0x80c2,
            0x4ee6,
            [0xaa, 0xd2, 0x28, 0xb3, 0x49, 0xa6, 0x86, 0x5b],
        ),
        Some(16 + 48 + EFI_TIME_LEN),
    ),
    (
        SignatureType::X509Sha512,
        g(
            0x446d_bf63,
            0x2502,
            0x4cda,
            [0xbc, 0xfa, 0x24, 0x65, 0xd2, 0xb0, 0xfe, 0x9d],
        ),
        Some(16 + 64 + EFI_TIME_LEN),
    ),
    (
        SignatureType::Sm3,
        g(
            0x5734_7f87,
            0x7a9b,
            0x403a,
            [0xb9, 0x3c, 0xdc, 0x4a, 0xfb, 0x7a, 0x0e, 0xbc],
        ),
        Some(16 + 32),
    ),
    (
        SignatureType::ExternalManagement,
        g(
            0x452e_8ced,
            0xdfff,
            0x4b8c,
            [0xae, 0x01, 0x51, 0x18, 0x86, 0x2e, 0x68, 0x2c],
        ),
        Some(16 + 1),
    ),
];

/// `EFI_CERT_X509_SM3_GUID`, kept out of [`TABLE`] because its size is not checked.
const X509_SM3: Guid = g(
    0x60d8_07e5,
    0x10b4,
    0x49a9,
    [0x93, 0x31, 0xe4, 0x04, 0x37, 0x88, 0x8d, 0x37],
);

impl SignatureType {
    /// Classify a `SignatureType` GUID.
    #[must_use]
    pub fn from_guid(guid: Guid) -> Self {
        if guid == X509_SM3 {
            return Self::X509Sm3;
        }
        TABLE
            .iter()
            .find(|(_, known, _)| *known == guid)
            .map_or(Self::Unknown(guid), |(kind, _, _)| *kind)
    }

    /// The GUID that names this type.
    #[must_use]
    pub fn guid(self) -> Guid {
        match self {
            Self::Unknown(guid) => guid,
            Self::X509Sm3 => X509_SM3,
            _ => TABLE
                .iter()
                .find(|(kind, _, _)| *kind == self)
                .map_or(Guid::ZERO, |(_, guid, _)| *guid),
        }
    }

    /// The `SignatureSize` this type fixes (owner GUID included), if it fixes one.
    #[must_use]
    pub fn signature_size(self) -> Option<usize> {
        TABLE
            .iter()
            .find(|(kind, _, _)| *kind == self)
            .and_then(|(_, _, size)| *size)
    }

    const fn is_known(self) -> bool {
        !matches!(self, Self::Unknown(_))
    }
}

fn u32_at(buf: &[u8], at: usize) -> Result<usize, Error> {
    let bytes = buf.get(at..at + 4).ok_or(Error::Truncated)?;
    let value = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    usize::try_from(value).map_err(|_| Error::Truncated)
}

/// One `EFI_SIGNATURE_LIST`: a type, a header and `n` equally sized signatures.
#[derive(Clone, Copy, Debug)]
pub struct SignatureList<'a> {
    kind: SignatureType,
    header: &'a [u8],
    signature_size: usize,
    body: &'a [u8],
}

impl<'a> SignatureList<'a> {
    /// Parse the list at the start of `buf` and return it with the bytes that follow it.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when `buf` is shorter than the list says; [`Error::BadListSize`],
    /// [`Error::BadHeaderSize`] and [`Error::BadSignatureSize`] when the three sizes disagree with each other or with
    /// the type; [`Error::UnexpectedHeader`] when a known type has a header.
    pub fn parse(buf: &'a [u8]) -> Result<(Self, &'a [u8]), Error> {
        let fixed = buf.get(..LIST_HEADER_LEN).ok_or(Error::Truncated)?;
        let mut guid = [0u8; 16];
        guid.copy_from_slice(&fixed[..16]);
        let kind = SignatureType::from_guid(Guid::from_bytes(guid));
        let list_size = u32_at(buf, 16)?;
        let header_size = u32_at(buf, 20)?;
        let signature_size = u32_at(buf, 24)?;
        if list_size < LIST_HEADER_LEN {
            return Err(Error::BadListSize);
        }
        let list = buf.get(..list_size).ok_or(Error::Truncated)?;
        let after_header = LIST_HEADER_LEN
            .checked_add(header_size)
            .filter(|end| *end <= list_size)
            .ok_or(Error::BadHeaderSize)?;
        if signature_size < OWNER_LEN {
            return Err(Error::BadSignatureSize);
        }
        let body = &list[after_header..];
        if body.len() % signature_size != 0 {
            return Err(Error::BadSignatureSize);
        }
        if kind.is_known() {
            if header_size != 0 {
                return Err(Error::UnexpectedHeader);
            }
            match (kind, kind.signature_size()) {
                (SignatureType::X509, _) if signature_size == OWNER_LEN => {
                    return Err(Error::BadSignatureSize);
                }
                (_, Some(fixed_size)) if fixed_size != signature_size => {
                    return Err(Error::BadSignatureSize);
                }
                _ => {}
            }
        }
        Ok((
            Self {
                kind,
                header: &list[LIST_HEADER_LEN..after_header],
                signature_size,
                body,
            },
            &buf[list_size..],
        ))
    }

    /// The list's type.
    #[must_use]
    pub const fn kind(&self) -> SignatureType {
        self.kind
    }

    /// `SignatureHeader`: always empty for a known type.
    #[must_use]
    pub const fn header(&self) -> &'a [u8] {
        self.header
    }

    /// `SignatureSize`, owner GUID included.
    #[must_use]
    pub const fn signature_size(&self) -> usize {
        self.signature_size
    }

    /// The number of signatures.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.body.len() / self.signature_size
    }

    /// Whether the list holds no signature.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.body.is_empty()
    }

    /// The signatures, in order.
    #[must_use]
    pub fn signatures(&self) -> Signatures<'a> {
        Signatures {
            chunks: self.body.chunks_exact(self.signature_size),
        }
    }

    /// For an `EFI_CERT_X509_SHA256/384/512` list: its revocation entries. `None` for any other type.
    #[must_use]
    pub fn x509_revocations(&self) -> Option<impl Iterator<Item = X509Revocation<'a>>> {
        matches!(
            self.kind,
            SignatureType::X509Sha256 | SignatureType::X509Sha384 | SignatureType::X509Sha512
        )
        .then(|| {
            self.signatures().map(|s| {
                let split = s.data.len() - EFI_TIME_LEN;
                X509Revocation {
                    owner: s.owner,
                    to_be_signed_hash: &s.data[..split],
                    time_of_revocation: EfiTime::parse(&s.data[split..]),
                }
            })
        })
    }
}

/// One `EFI_SIGNATURE_DATA`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Signature<'a> {
    /// `SignatureOwner`: the agent that added the entry.
    pub owner: Guid,
    /// `SignatureData`: for an X.509 list the DER certificate, never parsed here.
    pub data: &'a [u8],
}

/// Iterator over the signatures of one list.
#[derive(Clone, Debug)]
pub struct Signatures<'a> {
    chunks: core::slice::ChunksExact<'a, u8>,
}

impl<'a> Iterator for Signatures<'a> {
    type Item = Signature<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let chunk = self.chunks.next()?;
        let mut owner = [0u8; 16];
        owner.copy_from_slice(&chunk[..OWNER_LEN]);
        Some(Signature {
            owner: Guid::from_bytes(owner),
            data: &chunk[OWNER_LEN..],
        })
    }
}

/// A revoked certificate: the hash of its To-Be-Signed part and when it was revoked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct X509Revocation<'a> {
    /// `SignatureOwner`.
    pub owner: Guid,
    /// `ToBeSignedHash`: 32, 48 or 64 bytes by list type.
    pub to_be_signed_hash: &'a [u8],
    /// `TimeOfRevocation`; all zero means revoked at every time.
    pub time_of_revocation: EfiTime,
}

/// `EFI_TIME` (UEFI 2.11 8.3.1), fields in order; the 16-byte layout is derived from the field list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EfiTime {
    /// Year, 1900 to 9999.
    pub year: u16,
    /// Month, 1 to 12.
    pub month: u8,
    /// Day, 1 to 31.
    pub day: u8,
    /// Hour, 0 to 23.
    pub hour: u8,
    /// Minute, 0 to 59.
    pub minute: u8,
    /// Second, 0 to 59.
    pub second: u8,
    /// `Pad1`.
    pub pad1: u8,
    /// Nanosecond, 0 to 999,999,999.
    pub nanosecond: u32,
    /// Minutes from UTC, or 2047 for unspecified.
    pub time_zone: i16,
    /// Daylight bits.
    pub daylight: u8,
    /// `Pad2`.
    pub pad2: u8,
}

impl EfiTime {
    /// Read the 16 bytes of an `EFI_TIME`.
    #[must_use]
    pub fn from_bytes(bytes: &[u8; 16]) -> Self {
        Self::parse(bytes)
    }

    /// Read 16 bytes; the caller guarantees the length.
    fn parse(b: &[u8]) -> Self {
        Self {
            year: u16::from_le_bytes([b[0], b[1]]),
            month: b[2],
            day: b[3],
            hour: b[4],
            minute: b[5],
            second: b[6],
            pad1: b[7],
            nanosecond: u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
            time_zone: i16::from_le_bytes([b[12], b[13]]),
            daylight: b[14],
            pad2: b[15],
        }
    }

    /// Whether every field is zero (an always-revoked entry).
    #[must_use]
    pub const fn is_zero(&self) -> bool {
        self.year == 0
            && self.month == 0
            && self.day == 0
            && self.hour == 0
            && self.minute == 0
            && self.second == 0
            && self.pad1 == 0
            && self.nanosecond == 0
            && self.time_zone == 0
            && self.daylight == 0
            && self.pad2 == 0
    }
}

/// A signature database: zero or more lists back to back, as stored in `PK`, `KEK`, `db` and `dbx`.
///
/// Iteration is lazy. After the first error the iterator ends, so a corrupt tail cannot loop.
#[derive(Clone, Debug)]
pub struct Database<'a> {
    rest: &'a [u8],
}

impl<'a> Database<'a> {
    /// Wrap the bytes of a variable's data.
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }
}

impl<'a> Iterator for Database<'a> {
    type Item = Result<SignatureList<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        match SignatureList::parse(self.rest) {
            Ok((list, rest)) => {
                self.rest = rest;
                Some(Ok(list))
            }
            Err(e) => {
                self.rest = &[];
                Some(Err(e))
            }
        }
    }
}
