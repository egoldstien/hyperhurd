//! Trust anchor information. RFC 5280 6.1.1 (d), RFC 6818 4, RFC 9925 4.

use crate::reader::CertView;
use crate::trust_anchor_info::TrustAnchorInfo;
use x509kit::{Name, SubjectPublicKeyInfo};

/// The trusted issuer name, public key algorithm, public key and parameters (RFC 5280 6.1.1 (d) (1) to (4)).
///
/// The last three travel together as a `SubjectPublicKeyInfo`, which is how they are written down in practice:
/// a caller holding the four bare values encodes the SPKI once and decodes it with
/// [`x509kit::SubjectPublicKeyInfo::decode`]. An anchor taken from a certificate uses nothing but its subject
/// and key: its signature, validity and extensions are not examined, and any constraints it carries are not
/// applied (RFC 5280 6.2 paragraph 3, RFC 6818 4) unless the caller sets
/// [`crate::inputs::AnchorConstraints::Enforce`] in the [`crate::Inputs`] (RFC 5937 3.2, which maps them into the
/// initial inputs). An anchor taken from an RFC 5914 `TrustAnchorInfo` ([`crate::trust_anchor_info`]) carries its
/// `CertPathControls`, which are always enforced.
#[derive(Clone, Copy, Debug)]
pub struct TrustAnchor<'a> {
    pub(crate) name: Name<'a>,
    pub(crate) key: SubjectPublicKeyInfo<'a>,
    /// The certificate the anchor was taken from, when it was: the source of the constraints that are opt-in.
    pub(crate) certificate: Option<CertView<'a>>,
    /// The RFC 5914 `TrustAnchorInfo` the anchor was taken from, when it was: its `CertPathControls` are always
    /// enforced ([`crate::trust_anchor_info`]).
    pub(crate) info: Option<&'a TrustAnchorInfo<'a>>,
}

impl<'a> TrustAnchor<'a> {
    /// Anchor information as the caller constructs it: the trusted issuer name and the trusted key.
    #[must_use]
    pub const fn new(name: Name<'a>, key: SubjectPublicKeyInfo<'a>) -> Self {
        Self {
            name,
            key,
            certificate: None,
            info: None,
        }
    }

    /// Anchor information from a certificate: its subject is the trusted issuer name and its
    /// `subjectPublicKeyInfo` the algorithm, key and parameters (RFC 5280 6.1.1 (d) paragraph 10).
    #[must_use]
    pub const fn from_certificate(cert: &CertView<'a>) -> Self {
        Self {
            name: cert.subject(),
            key: cert.spki(),
            certificate: Some(*cert),
            info: None,
        }
    }

    /// Whether the anchor was taken from a certificate, whose constraints the caller may opt in to
    /// ([`crate::inputs::AnchorConstraints`]).
    #[must_use]
    pub const fn has_certificate(&self) -> bool {
        self.certificate.is_some()
    }

    /// The certificate the anchor was taken from, when it was (its key identifiers and encoding are what a path
    /// builder compares; [`crate::path_build`]).
    #[must_use]
    pub const fn certificate(&self) -> Option<CertView<'a>> {
        self.certificate
    }

    /// The trusted issuer name.
    #[must_use]
    pub const fn name(&self) -> Name<'a> {
        self.name
    }

    /// The trusted key with its algorithm and parameters.
    #[must_use]
    pub const fn key(&self) -> SubjectPublicKeyInfo<'a> {
        self.key
    }
}
