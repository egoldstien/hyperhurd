//! The certificate view over x509kit. RFC 5280 4.1 (the fields), 4.2 (extensions).
//!
//! A [`CertView`] borrows the caller's DER. The `tbsCertificate` octets it hands to the signature step are the
//! input's own, never re-encoded.

use x509kit::{
    AlgorithmIdentifier, Certificate, Decoded, Extension, Name, ParsedExtension, Policy,
    SubjectPublicKeyInfo, Validity, Version,
};

/// Why an extension lookup could not answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LookupError {
    /// x509kit could not parse at least one extension of the certificate, so the absence of the one asked for is
    /// not established (and an unparsed extension's criticality is unknown). Never read this as "absent".
    Unparsed,
    /// The extension is present but its value does not decode as its type.
    Undecodable,
}

/// One certificate, read strictly (or by the caller's x509kit [`Policy`]), borrowing its DER.
#[derive(Clone, Copy, Debug)]
pub struct CertView<'a> {
    der: &'a [u8],
    cert: Certificate<'a>,
    policy: Policy,
}

impl<'a> CertView<'a> {
    /// Read one certificate under `policy`.
    ///
    /// # Errors
    /// Anything x509kit refuses: the structure, an `AlgorithmIdentifier` that differs between `signature` and
    /// `signatureAlgorithm`, a duplicate extension, a bad time.
    pub fn read(der: &'a [u8], policy: &Policy) -> Result<Self, x509kit::Error> {
        Ok(Self {
            der,
            cert: x509kit::read_with(der, policy)?,
            policy: *policy,
        })
    }

    /// The certificate's complete DER, as the caller gave it.
    #[must_use]
    pub const fn der(&self) -> &'a [u8] {
        self.der
    }

    /// The exact `tbsCertificate` encoding inside the input: the octets the signature covers.
    #[must_use]
    pub const fn tbs_der(&self) -> &'a [u8] {
        self.cert.tbs_certificate
    }

    /// The `signatureValue` octets, or `None` when the BIT STRING has unused bits (not a whole number of octets).
    #[must_use]
    pub fn signature(&self) -> Option<&'a [u8]> {
        let bits = self.cert.signature_value;
        (bits.unused_bits() == 0).then(|| bits.data())
    }

    /// The outer `signatureAlgorithm`.
    #[must_use]
    pub const fn signature_algorithm(&self) -> AlgorithmIdentifier<'a> {
        self.cert.signature_algorithm
    }

    /// The version.
    #[must_use]
    pub const fn version(&self) -> Version {
        self.cert.tbs.version
    }

    /// The contents of `serialNumber`, a minimal two's-complement integer (RFC 5280 4.1.2.2), as encoded.
    #[must_use]
    pub const fn serial_number(&self) -> &'a [u8] {
        self.cert.tbs.serial_number
    }

    /// The issuer name.
    #[must_use]
    pub const fn issuer(&self) -> Name<'a> {
        self.cert.tbs.issuer
    }

    /// The subject name.
    #[must_use]
    pub const fn subject(&self) -> Name<'a> {
        self.cert.tbs.subject
    }

    /// The validity period.
    #[must_use]
    pub const fn validity(&self) -> Validity<'a> {
        self.cert.tbs.validity
    }

    /// The `subjectPublicKeyInfo`.
    #[must_use]
    pub const fn spki(&self) -> SubjectPublicKeyInfo<'a> {
        self.cert.tbs.spki
    }

    /// The departures from the RFC 5280 profile that x509kit's lint reports for this certificate, decoded under this
    /// view's policy. A report, not a verdict: the callers in this crate pick the findings that bind a validator.
    #[must_use]
    pub fn profile_findings(&self) -> x509kit::profile::Findings {
        x509kit::profile::lint_with(&self.cert, &self.policy)
    }

    /// The findings of x509kit's CNSA 2.0 certificate lint (`draft-jenkins-cnsa2-pkix-profile-08`, a draft).
    #[must_use]
    pub fn cnsa2_findings(&self) -> x509kit::cnsa2::Cnsa2Findings {
        x509kit::cnsa2::lint_cnsa2(&self.cert)
    }

    /// The extension list x509kit holds, for the iteration the caller wants.
    #[must_use]
    pub const fn extensions(&self) -> x509kit::Extensions<'a> {
        self.cert.tbs.extensions
    }

    /// True when any extension could not be parsed (its criticality is then unknown).
    #[must_use]
    pub fn has_unparsed_extension(&self) -> bool {
        self.extensions()
            .iter()
            .any(|e| matches!(e, Extension::Unparsed { .. }))
    }

    /// The extension with these OID arcs: `Ok(Some)` with its `critical` flag (absent means FALSE) and value,
    /// `Ok(None)` when the certificate has no such extension, and `Err(Unparsed)` when x509kit could not parse
    /// some extension and the answer cannot be "absent".
    ///
    /// # Errors
    /// [`LookupError::Unparsed`] as described.
    pub fn extension(&self, arcs: &[u64]) -> Result<Option<ParsedExtension<'a>>, LookupError> {
        let mut unparsed = false;
        for e in &self.extensions() {
            match e {
                Extension::Parsed(p) if x509kit::oids::is(&p.oid, arcs) => return Ok(Some(p)),
                Extension::Parsed(_) => {}
                Extension::Unparsed { .. } => unparsed = true,
            }
        }
        if unparsed {
            Err(LookupError::Unparsed)
        } else {
            Ok(None)
        }
    }

    /// The extension with these arcs, decoded by x509kit under this view's policy, with its critical flag.
    ///
    /// # Errors
    /// [`LookupError::Unparsed`] as for [`CertView::extension`]; [`LookupError::Undecodable`] when the value does
    /// not decode.
    pub fn decoded(&self, arcs: &[u64]) -> Result<Option<(bool, Decoded<'a>)>, LookupError> {
        match self.extension(arcs)? {
            None => Ok(None),
            Some(p) => self.decoded_extension(&p).map(|d| Some((p.critical, d))),
        }
    }

    /// Decode one extension of this certificate under this view's policy.
    ///
    /// # Errors
    /// [`LookupError::Undecodable`].
    pub fn decoded_extension(&self, p: &ParsedExtension<'a>) -> Result<Decoded<'a>, LookupError> {
        p.decode(&self.policy).map_err(|_| LookupError::Undecodable)
    }
}
