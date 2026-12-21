//! Typed errors. None carries input octets, so no secret reaches an error value or its `Display`.

use core::fmt;

/// Why a key load, a key read or a summary failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// pemkit refused the PEM text.
    Pem(pemkit::PemError),
    /// The DER reader refused the DER encoding.
    Der(pemkit::DerError),
    /// x509kit refused the certificate.
    Certificate(x509kit::Error),
    /// The encoding is DER but not the structure that was asked for.
    Invalid(&'static str),
    /// Well formed but outside what this crate handles (a curve, a key type, multi-prime RSA ...).
    Unsupported(&'static str),
    /// The key is encrypted (`ENCRYPTED PRIVATE KEY`, an `EncryptedPrivateKeyInfo`, or a legacy
    /// `Proc-Type: 4,ENCRYPTED` PEM). Decrypt it first; this crate has no password input.
    EncryptedKey,
    /// tlskit refused the key material (a scalar out of range, a modulus it does not accept, `p * q` not
    /// equal to `n`, `(n, e, d)` inconsistent ...).
    KeyRejected,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pem(e) => write!(f, "PEM: {e}"),
            Self::Der(e) => write!(f, "DER: {e}"),
            Self::Certificate(e) => write!(f, "certificate: {e}"),
            Self::Invalid(s) => write!(f, "invalid structure: {s}"),
            Self::Unsupported(s) => write!(f, "unsupported: {s}"),
            Self::EncryptedKey => f.write_str("the private key is encrypted; decrypt it first"),
            Self::KeyRejected => f.write_str("the key material was refused"),
        }
    }
}

impl std::error::Error for Error {}

impl From<pemkit::PemError> for Error {
    fn from(e: pemkit::PemError) -> Self {
        Self::Pem(e)
    }
}
impl From<pemkit::DerError> for Error {
    fn from(e: pemkit::DerError) -> Self {
        Self::Der(e)
    }
}
impl From<x509kit::Error> for Error {
    fn from(e: x509kit::Error) -> Self {
        Self::Certificate(e)
    }
}
impl From<tlskit::spki::Error> for Error {
    /// What the core's certificate and pin code refused, in this crate's terms.
    fn from(e: tlskit::spki::Error) -> Self {
        use tlskit::spki::Error as Core;
        match e {
            Core::Certificate(e) | Core::KeyEncoding(e @ x509kit::Error::Structure(_)) => {
                Self::Certificate(e)
            }
            Core::KeyEncoding(x509kit::Error::Der(e)) => Self::Der(e),
            Core::Invalid(s) => Self::Invalid(s),
            Core::Unsupported(s) => Self::Unsupported(s),
            _ => Self::Unsupported("key error this adapter does not know"),
        }
    }
}
impl From<pemkit::KeyError> for Error {
    /// The mapping of `docs/notes/tlskit-pki.md`: each pemkit failure keeps its meaning;
    /// `NoKey` is an invalid-structure error, as it was before the split.
    fn from(e: pemkit::KeyError) -> Self {
        match e {
            pemkit::KeyError::Pem(e) => Self::Pem(e),
            pemkit::KeyError::Der(e) => Self::Der(e),
            pemkit::KeyError::Invalid(s) => Self::Invalid(s),
            pemkit::KeyError::Unsupported(s) => Self::Unsupported(s),
            pemkit::KeyError::Encrypted => Self::EncryptedKey,
            pemkit::KeyError::NoKey => Self::Invalid("no private key block in the PEM text"),
            _ => Self::Unsupported("key error this adapter does not know"),
        }
    }
}

/// The crate's result type.
pub type Result<T> = core::result::Result<T, Error>;
