//! How `db` can authorise an image: which database entry types a certificate-table entry is checked against (row
//! `sb.sig.select`), an image with no signature (row `sb.sig.unsigned`) and a signer chain against the X.509 entries of
//! `db` (row `sb.db.cert-match`).
//!
//! Nothing here is a whole verdict for a signed image: [`cert_match`] says only that `db` holds a chain certificate,
//! and the `dbx` certificate and timestamp rules must still be applied to that signature and every other one.

use crate::hash::{Decision, HashAlg, decide};
use crate::model::{Database, Image};
use crate::revocation::{HashPolicy, image_hash_hits};
use crate::seam::SignerResult;
use crate::types::EntryKind;
use crate::verdict::{Reason, Rule, Shortfall, Step, Verdict};

/// `wCertificateType` for PKCS #7 signed data in the Authenticode format (UEFI 2.11 32.2.4.1).
pub const WIN_CERT_TYPE_PKCS_SIGNED_DATA: u16 = 0x0002;
/// `wCertificateType` for `WIN_CERTIFICATE_EFI_PKCS1_15` (UEFI 2.11 32.2.4.1).
pub const WIN_CERT_TYPE_EFI_PKCS115: u16 = 0x0EF0;
/// `wCertificateType` for `WIN_CERTIFICATE_UEFI_GUID` (UEFI 2.11 32.2.4.1).
pub const WIN_CERT_TYPE_EFI_GUID: u16 = 0x0EF1;

pub use crate::model::CertType;

/// A certificate-table entry of one of the forms UEFI 2.11 32.2.4 defines.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertificateForm {
    /// `WIN_CERT_TYPE_PKCS_SIGNED_DATA`.
    PkcsSignedData,
    /// `WIN_CERT_TYPE_EFI_GUID` with `EFI_CERT_TYPE_PKCS7_GUID`.
    UefiPkcs7,
    /// `WIN_CERT_TYPE_EFI_PKCS115`.
    EfiPkcs115,
    /// `WIN_CERT_TYPE_EFI_GUID` with `EFI_CERT_TYPE_RSA2048_SHA256_GUID`.
    UefiRsa2048Sha256,
}

/// The database types that hold a hash of the image. Table 32.4 makes them applicable whether or not the image carries
/// a certificate.
pub const IMAGE_HASH_KINDS: [EntryKind; 6] = [
    EntryKind::Sha1,
    EntryKind::Sha224,
    EntryKind::Sha256,
    EntryKind::Sha384,
    EntryKind::Sha512,
    EntryKind::Sm3,
];

impl CertificateForm {
    /// The database types Table 32.4 (UEFI 2.11 32.2.4.1) lists for this form, besides [`IMAGE_HASH_KINDS`].
    ///
    /// This is every type the form is *checked against*, not every type that can authorise it: the `X509Sha*` and
    /// `X509Sm3` entries name revoked certificates (32.5.1), and [`cert_match`] reads `X509` entries only.
    #[must_use]
    pub const fn database_kinds(self) -> &'static [EntryKind] {
        match self {
            Self::PkcsSignedData | Self::UefiPkcs7 => &[
                EntryKind::X509,
                EntryKind::Rsa2048,
                EntryKind::X509Sha256,
                EntryKind::X509Sha384,
                EntryKind::X509Sha512,
                EntryKind::X509Sm3,
            ],
            Self::EfiPkcs115 | Self::UefiRsa2048Sha256 => &[EntryKind::Rsa2048],
        }
    }
}

/// Why a certificate-table entry has no form to check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// `wCertificateType` is not one UEFI 2.11 32.2.4.1 defines.
    UnknownCertificateType(u16),
    /// `WIN_CERT_TYPE_EFI_GUID` with a `CertType` GUID that 32.2.4.3 does not define.
    UnknownCertType,
    /// `WIN_CERT_TYPE_EFI_GUID` and the caller gave no `CertType` (for example a truncated entry).
    MissingCertType,
}

/// What [`select`] says about one certificate-table entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Selection {
    /// A PKCS #7 form: check it through the verifier seam against [`CertificateForm::database_kinds`].
    Supported(CertificateForm),
    /// A form UEFI defines that sbkit does not check: the raw RSA-2048 key and PKCS #1 v1.5 forms (ROADMAP.md, D7). It
    /// authorises nothing here.
    Unsupported(CertificateForm),
    /// Not a form UEFI defines.
    Refused(Refusal),
}

/// Classify one certificate-table entry by its `wCertificateType` (row `sb.sig.select`). `cert_type` is read only when
/// the type is [`WIN_CERT_TYPE_EFI_GUID`] and is ignored otherwise.
#[must_use]
pub const fn select(certificate_type: u16, cert_type: Option<CertType>) -> Selection {
    match (certificate_type, cert_type) {
        (WIN_CERT_TYPE_PKCS_SIGNED_DATA, _) => {
            Selection::Supported(CertificateForm::PkcsSignedData)
        }
        (WIN_CERT_TYPE_EFI_PKCS115, _) => Selection::Unsupported(CertificateForm::EfiPkcs115),
        (WIN_CERT_TYPE_EFI_GUID, Some(CertType::Pkcs7)) => {
            Selection::Supported(CertificateForm::UefiPkcs7)
        }
        (WIN_CERT_TYPE_EFI_GUID, Some(CertType::Rsa2048Sha256)) => {
            Selection::Unsupported(CertificateForm::UefiRsa2048Sha256)
        }
        (WIN_CERT_TYPE_EFI_GUID, Some(CertType::Other)) => {
            Selection::Refused(Refusal::UnknownCertType)
        }
        (WIN_CERT_TYPE_EFI_GUID, None) => Selection::Refused(Refusal::MissingCertType),
        (other, _) => Selection::Refused(Refusal::UnknownCertificateType(other)),
    }
}

/// What the specification does not say about an unsigned image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnsignedGap {
    /// No rule is stated for unsigned images as such: one that `db` does not list is simply not found there.
    NoRule,
    /// Table 32.5 has no status for an unsigned image that `db` authorises by hash: every status except
    /// `EFI_IMAGE_EXECUTION_AUTH_UNTESTED` ("no certificates") requires at least one certificate.
    NoExecutionStatus,
}

impl UnsignedGap {
    /// The section where the statement is missing.
    #[must_use]
    pub const fn cite(self) -> &'static str {
        match self {
            Self::NoRule => "UEFI 2.11 32.5.3.3",
            Self::NoExecutionStatus => "UEFI 2.11 32.4.2, Table 32.5",
        }
    }
}

/// The answer for an image with no signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unsigned {
    /// The rule, the verdict ([`Step::result`]) and the entry that matched: an index into `db.hashes` for
    /// [`Rule::DbHash`], into `dbx.hashes` for [`Rule::DbxHash`].
    pub step: Step,
    /// The algorithm of the digest that matched.
    pub alg: Option<HashAlg>,
    /// What UEFI leaves unsaid about this answer.
    pub gaps: &'static [UnsignedGap],
}

/// Decide an image with no signature (row `sb.sig.unsigned`): only a `db` hash entry authorises it. `None` when
/// `image.signatures` is not empty.
///
/// Every digest is looked up with [`decide`], so a `dbx` hash of any of them forbids the image whichever digest `db`
/// lists. No certificate entry is read. Whether policy is enforced at all is the caller's question
/// ([`crate::mode`]).
///
/// [`Image::signatures`] holds every certificate-table entry, so this answers only an image with none; pass them all.
#[must_use]
pub fn unsigned(image: &Image<'_>, db: &Database<'_>, dbx: &Database<'_>) -> Option<Unsigned> {
    if !image.signatures.is_empty() {
        return None;
    }
    let mut step = Step::new(Rule::NoMatch, Verdict::NotFound);
    let mut alg = None;
    // A `dbx` question that cannot be asked (no digest at all, no digest of an algorithm `dbx` uses, an entry the
    // caller could not pass) keeps the answer from being `Allowed`.
    let unasked = if image.digests.is_empty() {
        Some(Shortfall::NoDigest)
    } else if dbx.unhandled > 0 {
        Some(Shortfall::UnhandledDatabaseEntries)
    } else if !image_hash_hits(dbx.hashes, image.digests, HashPolicy::default())
        .problems
        .is_empty()
    {
        Some(Shortfall::DbxHashUnanswerable)
    } else {
        None
    };
    for d in image.digests {
        let (rule, result, hit) = match decide(db.hashes, dbx.hashes, d.alg, d.digest) {
            Decision::Forbidden(hit) => (Rule::DbxHash, Verdict::Forbidden, hit),
            Decision::Allowed(hit) if alg.is_none() => (Rule::DbHash, Verdict::Allowed, hit),
            Decision::Allowed(_) | Decision::NotFound => continue,
        };
        step = Step {
            entry: Some(hit.index),
            owner: Some(hit.owner),
            ..Step::new(rule, result)
        };
        alg = Some(d.alg);
        if result == Verdict::Forbidden {
            break;
        }
    }
    if let (Some(missing), true) = (unasked, step.result != Verdict::Forbidden) {
        step = Step::firmware(Rule::DbxHash, Reason::CouldNotAsk(missing));
        alg = None;
    }
    Some(Unsigned {
        step,
        alg,
        gaps: &[UnsignedGap::NoRule, UnsignedGap::NoExecutionStatus],
    })
}

/// A chain certificate that `db` holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CertMatch {
    /// Position in [`SignerResult::chain`]; 0 is the leaf.
    pub chain_index: usize,
    /// Index into `db.certificates`.
    pub entry: usize,
    /// That entry's `SignatureOwner`.
    pub owner: [u8; 16],
}

/// Find the first certificate of the verifier's chain, leaf first, that is byte-equal to an `EFI_CERT_X509` entry of
/// `db` (row `sb.db.cert-match`; a match at any level of the chain counts, UEFI 2.11 32.2.4.1 note).
///
/// Only [`Database::certificates`] is read: a hash entry never authorises a signature here, and an empty entry matches
/// nothing. [`SignerResult::signer_cert_der`] is not looked at separately, because the chain starts with the signer.
///
/// A match is not an "allowed": the `dbx` rules still apply.
#[must_use]
pub fn cert_match(signer: &SignerResult, db: &Database<'_>) -> Option<CertMatch> {
    signer
        .chain
        .iter()
        .enumerate()
        .find_map(|(chain_index, cert)| {
            db.certificates
                .iter()
                .enumerate()
                .find(|(_, e)| !e.der.is_empty() && e.der == cert.as_slice())
                .map(|(entry, e)| CertMatch {
                    chain_index,
                    entry,
                    owner: e.owner,
                })
        })
}
