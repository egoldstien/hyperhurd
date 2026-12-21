//! Authenticated-variable descriptors (UEFI 2.11 8.2.3, 8.2.6, 32.2.4). The PKCS #7 blob is handed out as bytes;
//! nothing here hashes or verifies (`signeddata` owns PKCS #7). `EFI_VARIABLE_AUTHENTICATION_3` (the enhanced
//! authentication form) is not supported: no parser for it exists, pending owner decision D3 in `ROADMAP.md`.

use crate::sig::EfiTime;
use crate::var::VariableName;
use crate::{Error, Guid};

/// `WIN_CERT_TYPE_EFI_GUID`.
pub const WIN_CERT_TYPE_EFI_GUID: u16 = 0x0EF1;
/// `WIN_CERT_TYPE_EFI_PKCS115`.
pub const WIN_CERT_TYPE_EFI_PKCS115: u16 = 0x0EF0;
/// `WIN_CERT_TYPE_PKCS_SIGNED_DATA`.
pub const WIN_CERT_TYPE_PKCS_SIGNED_DATA: u16 = 0x0002;
/// Bytes of `WIN_CERTIFICATE`: `dwLength` u32, `wRevision` u16, `wCertificateType` u16.
pub const WIN_CERT_HEADER_LEN: usize = 8;
/// Bytes of the `EFI_GUID CertType` after the header of `WIN_CERTIFICATE_UEFI_GUID`.
pub const CERT_TYPE_LEN: usize = 16;

/// `EFI_CERT_TYPE_PKCS7_GUID` (32.2.4.3).
pub const EFI_CERT_TYPE_PKCS7_GUID: Guid = Guid::from_fields(
    0x4aaf_d29d,
    0x68df,
    0x49ee,
    [0x8a, 0xa9, 0x34, 0x7d, 0x37, 0x56, 0x65, 0xa7],
);

/// A `WIN_CERTIFICATE` header and the bytes it covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct WinCertificate<'a> {
    /// `wRevision` (0x0200 is the current value; not enforced).
    pub revision: u16,
    /// `wCertificateType`.
    pub cert_type: u16,
    /// Everything after the 8-byte header up to `dwLength`.
    pub body: &'a [u8],
}

impl<'a> WinCertificate<'a> {
    /// Parse the certificate at the start of `buf`; return it with the bytes after `dwLength`.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when `buf` is shorter than `dwLength`; [`Error::Invalid`] when `dwLength` is below 8.
    pub fn parse(buf: &'a [u8]) -> Result<(Self, &'a [u8]), Error> {
        let head = buf.get(..WIN_CERT_HEADER_LEN).ok_or(Error::Truncated)?;
        let len = usize::try_from(u32::from_le_bytes([head[0], head[1], head[2], head[3]]))
            .map_err(|_| Error::Truncated)?;
        if len < WIN_CERT_HEADER_LEN {
            return Err(Error::Invalid(
                "dwLength is smaller than the WIN_CERTIFICATE header",
            ));
        }
        let whole = buf.get(..len).ok_or(Error::Truncated)?;
        Ok((
            Self {
                revision: u16::from_le_bytes([head[4], head[5]]),
                cert_type: u16::from_le_bytes([head[6], head[7]]),
                body: &whole[WIN_CERT_HEADER_LEN..],
            },
            &buf[len..],
        ))
    }

    /// View as `WIN_CERTIFICATE_UEFI_GUID`: the `CertType` GUID and `CertData`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when `wCertificateType` is not `WIN_CERT_TYPE_EFI_GUID` or the body lacks the GUID.
    pub fn uefi_guid(&self) -> Result<(Guid, &'a [u8]), Error> {
        if self.cert_type != WIN_CERT_TYPE_EFI_GUID {
            return Err(Error::Invalid(
                "wCertificateType is not WIN_CERT_TYPE_EFI_GUID",
            ));
        }
        let guid = self
            .body
            .get(..CERT_TYPE_LEN)
            .ok_or(Error::Invalid("no room for CertType"))?;
        let mut b = [0u8; 16];
        b.copy_from_slice(guid);
        Ok((Guid::from_bytes(b), &self.body[CERT_TYPE_LEN..]))
    }
}

/// `EFI_VARIABLE_AUTHENTICATION_2`: a time stamp and a PKCS #7 `WIN_CERTIFICATE_UEFI_GUID`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct AuthV2<'a> {
    /// The time stamp as received (16 bytes), for the digest input.
    pub timestamp_bytes: [u8; 16],
    /// The time stamp decoded; its pad fields are zero.
    pub timestamp: EfiTime,
    /// The DER PKCS #7 `SignedData` (with or without its `ContentInfo` wrapper, 8.2.6), not parsed here.
    pub pkcs7: &'a [u8],
}

impl<'a> AuthV2<'a> {
    /// Split a `SetVariable` data buffer into the descriptor and the new value that follows it.
    ///
    /// # Errors
    ///
    /// Truncation and structure errors from [`WinCertificate`]; [`Error::Invalid`] for a non-zero pad field of the
    /// time stamp (8.2.3, 8.2.6) or a `CertType` other than `EFI_CERT_TYPE_PKCS7_GUID`.
    pub fn parse(buf: &'a [u8]) -> Result<(Self, &'a [u8]), Error> {
        let raw: [u8; 16] = buf
            .get(..16)
            .ok_or(Error::Truncated)?
            .try_into()
            .map_err(|_| Error::Truncated)?;
        let timestamp = EfiTime::from_bytes(&raw);
        if timestamp.pad1 != 0
            || timestamp.nanosecond != 0
            || timestamp.time_zone != 0
            || timestamp.daylight != 0
            || timestamp.pad2 != 0
        {
            return Err(Error::Invalid(
                "Pad1, Nanosecond, TimeZone, Daylight and Pad2 must be zero",
            ));
        }
        let (cert, rest) = WinCertificate::parse(&buf[16..])?;
        let (kind, data) = cert.uefi_guid()?;
        if kind != EFI_CERT_TYPE_PKCS7_GUID {
            return Err(Error::Invalid("CertType is not EFI_CERT_TYPE_PKCS7_GUID"));
        }
        Ok((
            Self {
                timestamp_bytes: raw,
                timestamp,
                pkcs7: data,
            },
            rest,
        ))
    }

    /// The pieces the signed digest covers, in the order 8.2.6 gives them. Nothing is hashed.
    ///
    /// 8.2.6 does not print the width of `Attributes`; it is taken to be the `UINT32` of the `SetVariable()` parameter
    /// it names (8.2.3), which is an inference.
    #[must_use]
    pub fn digest_parts(
        &self,
        name: &VariableName<'a>,
        vendor: Guid,
        attributes: u32,
        value: &'a [u8],
    ) -> DigestParts<'a> {
        DigestParts {
            name: name.bytes(),
            vendor: *vendor.as_bytes(),
            attributes: attributes.to_le_bytes(),
            timestamp: self.timestamp_bytes,
            value,
        }
    }
}

/// The five inputs of the authenticated-variable digest (8.2.6), in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct DigestParts<'a> {
    /// `VariableName` without its terminator.
    pub name: &'a [u8],
    /// `VendorGuid`.
    pub vendor: [u8; 16],
    /// `Attributes`, 4 bytes (inferred from the `UINT32` parameter).
    pub attributes: [u8; 4],
    /// `TimeStamp`.
    pub timestamp: [u8; 16],
    /// The new variable content.
    pub value: &'a [u8],
}

impl<'a> DigestParts<'a> {
    /// The parts as slices, in digest order.
    #[must_use]
    pub fn in_order(&'a self) -> [&'a [u8]; 5] {
        [
            self.name,
            &self.vendor,
            &self.attributes,
            &self.timestamp,
            self.value,
        ]
    }
}
