//! The inputs of an evaluation (row `sb.in.model`): owned or borrowed plain data the caller fills from whatever parsed
//! the image and the databases. No `efikit` or `pekit` type appears here (ROADMAP.md, D3), and sbkit parses no DER, GUID
//! or PE structure.

use crate::hash::{HashAlg, HashEntry};

/// A point in time as calendar fields, the shape of `EFI_TIME` without its time zone (UEFI 2.11 8.3.1). Comparison is
/// field by field, so the caller must give both sides in the same zone (UTC is what a timestamp carries).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time {
    /// Year.
    pub year: u16,
    /// Month, 1 to 12.
    pub month: u8,
    /// Day of month.
    pub day: u8,
    /// Hour.
    pub hour: u8,
    /// Minute.
    pub minute: u8,
    /// Second.
    pub second: u8,
}

impl Time {
    /// True when every field is zero: in an `EFI_CERT_X509_SHA*` entry this means "revoked at every time".
    #[must_use]
    pub fn is_zero(&self) -> bool {
        *self == Self::default()
    }
}

/// An `EFI_CERT_X509_GUID` entry: a DER certificate, never parsed by sbkit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CertEntry<'a> {
    /// `SignatureOwner`.
    pub owner: [u8; 16],
    /// The certificate, DER.
    pub der: &'a [u8],
}

/// An `EFI_CERT_X509_SHA256/384/512_GUID` entry: the hash of a certificate's To-Be-Signed part and when it was revoked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RevocationEntry<'a> {
    /// `SignatureOwner`.
    pub owner: [u8; 16],
    /// The hash algorithm the entry type names.
    pub alg: HashAlg,
    /// `ToBeSignedHash`.
    pub tbs_hash: &'a [u8],
    /// `TimeOfRevocation`; all zero means always revoked.
    pub time_of_revocation: Time,
}

/// One signature database (`db`, `dbx` or `dbt`), entries already classified by type.
#[derive(Clone, Copy, Debug, Default)]
pub struct Database<'a> {
    /// `EFI_CERT_SHA*` image-hash entries.
    pub hashes: &'a [HashEntry<'a>],
    /// `EFI_CERT_X509` entries.
    pub certificates: &'a [CertEntry<'a>],
    /// `EFI_CERT_X509_SHA*` entries.
    pub revocations: &'a [RevocationEntry<'a>],
    /// Entries the caller could not pass in one of the lists above (unknown type, SM3, legacy RSA, wrong size). A
    /// `dbx` with any is never answered `Allowed`: something in it was not asked about.
    pub unhandled: usize,
}

/// One digest of the image, with the algorithm that produced it.
#[derive(Clone, Copy, Debug)]
pub struct ImageDigest<'a> {
    /// The algorithm.
    pub alg: HashAlg,
    /// The Authenticode digest.
    pub digest: &'a [u8],
}

/// The `CertType` GUID of a `WIN_CERTIFICATE_UEFI_GUID` entry (UEFI 2.11 32.2.4.3), already classified by the caller:
/// sbkit holds no GUID bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertType {
    /// `EFI_CERT_TYPE_RSA2048_SHA256_GUID`.
    Rsa2048Sha256,
    /// `EFI_CERT_TYPE_PKCS7_GUID`.
    Pkcs7,
    /// Any other GUID.
    Other,
}

/// One `WIN_CERTIFICATE` entry of the image's certificate table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signature<'a> {
    /// `wCertificateType`.
    pub certificate_type: u16,
    /// The `CertType`, for a `WIN_CERT_TYPE_EFI_GUID` entry.
    pub cert_type: Option<CertType>,
    /// The signature data (`bCertificate`, after the `CertType` where there is one).
    pub blob: &'a [u8],
}

/// What the caller read from the image. `signatures` are **every** entry of the certificate table, in table order; an
/// unsigned image has none.
#[derive(Clone, Copy, Debug, Default)]
pub struct Image<'a> {
    /// The digests the caller computed.
    pub digests: &'a [ImageDigest<'a>],
    /// The certificate-table entries.
    pub signatures: &'a [Signature<'a>],
}
