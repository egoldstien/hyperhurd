//! The PEM labels this crate gives a meaning to.
//!
//! RFC 7468 §4 (Figure 4) lists the labels it standardises; `RSA PRIVATE KEY` is not among them and no RFC read
//! for this crate names it (it is the OpenSSL convention for a PKCS #1 `RSAPrivateKey`, **unverified** against
//! any specification), while RFC 5915 §4¶4 names `EC PRIVATE KEY`. The legacy spellings RFC 7468 §5.1¶4, §6¶4
//! and §8¶4 discourage (`X509 CERTIFICATE`, `X.509 CERTIFICATE`, `CRL`, `CERTIFICATE CHAIN`) are deliberately
//! **not** treated as equivalent to the standard labels; RFC 7468 §7¶4 allows `NEW CERTIFICATE REQUEST` to be
//! read as `CERTIFICATE REQUEST` and this crate does not do that either. They are [`Label::Other`].
//! Matching is exact and case-sensitive (RFC 7468 §2¶2 "formally case-sensitive, uppercase").

/// A label, as far as this crate knows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Label {
    /// `CERTIFICATE`, RFC 7468 §5.
    Certificate,
    /// `X509 CRL`, RFC 7468 §6.
    X509Crl,
    /// `CERTIFICATE REQUEST`, RFC 7468 §7.
    CertificateRequest,
    /// `PKCS7`, RFC 7468 §8.
    Pkcs7,
    /// `CMS`, RFC 7468 §9.
    Cms,
    /// `PRIVATE KEY`: an unencrypted PKCS #8 `PrivateKeyInfo` (`OneAsymmetricKey`), RFC 7468 §10, RFC 5958 §5¶8.
    PrivateKey,
    /// `ENCRYPTED PRIVATE KEY`: an `EncryptedPrivateKeyInfo`, RFC 7468 §11, RFC 5958 §5¶6.
    EncryptedPrivateKey,
    /// `ATTRIBUTE CERTIFICATE`, RFC 7468 §12.
    AttributeCertificate,
    /// `PUBLIC KEY`: a `SubjectPublicKeyInfo`, RFC 7468 §13.
    PublicKey,
    /// `RSA PUBLIC KEY`: a PKCS #1 `RSAPublicKey` (RFC 8017 A.1.1; the label is OpenSSL convention, unverified against
    /// an RFC).
    RsaPublicKey,
    /// `RSA PRIVATE KEY`: a PKCS #1 `RSAPrivateKey` (OpenSSL convention, unverified against an RFC).
    RsaPrivateKey,
    /// `EC PRIVATE KEY`: an `ECPrivateKey`, RFC 5915 §4¶4.
    EcPrivateKey,
    /// Any other label, including the legacy spellings named in the module documentation.
    Other,
}

impl Label {
    /// Classify `label` by exact comparison.
    #[must_use]
    pub fn of(label: &str) -> Self {
        match label {
            "CERTIFICATE" => Self::Certificate,
            "X509 CRL" => Self::X509Crl,
            "CERTIFICATE REQUEST" => Self::CertificateRequest,
            "PKCS7" => Self::Pkcs7,
            "CMS" => Self::Cms,
            "PRIVATE KEY" => Self::PrivateKey,
            "ENCRYPTED PRIVATE KEY" => Self::EncryptedPrivateKey,
            "ATTRIBUTE CERTIFICATE" => Self::AttributeCertificate,
            "PUBLIC KEY" => Self::PublicKey,
            "RSA PUBLIC KEY" => Self::RsaPublicKey,
            "RSA PRIVATE KEY" => Self::RsaPrivateKey,
            "EC PRIVATE KEY" => Self::EcPrivateKey,
            _ => Self::Other,
        }
    }

    /// The label text, `None` for [`Label::Other`].
    #[must_use]
    pub const fn as_str(self) -> Option<&'static str> {
        Some(match self {
            Self::Certificate => "CERTIFICATE",
            Self::X509Crl => "X509 CRL",
            Self::CertificateRequest => "CERTIFICATE REQUEST",
            Self::Pkcs7 => "PKCS7",
            Self::Cms => "CMS",
            Self::PrivateKey => "PRIVATE KEY",
            Self::EncryptedPrivateKey => "ENCRYPTED PRIVATE KEY",
            Self::AttributeCertificate => "ATTRIBUTE CERTIFICATE",
            Self::PublicKey => "PUBLIC KEY",
            Self::RsaPublicKey => "RSA PUBLIC KEY",
            Self::RsaPrivateKey => "RSA PRIVATE KEY",
            Self::EcPrivateKey => "EC PRIVATE KEY",
            Self::Other => return None,
        })
    }

    /// True for the labels whose content is secret: the three private key labels and the encrypted one.
    #[must_use]
    pub const fn is_private(self) -> bool {
        matches!(
            self,
            Self::PrivateKey | Self::EncryptedPrivateKey | Self::RsaPrivateKey | Self::EcPrivateKey
        )
    }
}
