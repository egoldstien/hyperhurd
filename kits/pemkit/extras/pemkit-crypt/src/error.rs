//! The typed error of this package. Payloads are static strings, numbers taken from public parameters and wrapped
//! pemkit or berkit errors: **never input octets**, never a password, key or plaintext.

use core::fmt;
use pemkit::{KeyError, PemError};

/// What was recognised but is refused, by design or because it is outside this package.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Unsupported {
    /// PBES1 (RFC 8018 section 6.1, Appendix A.3: MD2 or MD5 or SHA-1 with DES or RC2): legacy and not proposed.
    Pbes1,
    /// Any other `EncryptedPrivateKeyInfo` algorithm than `id-PBES2` (PKCS #12 `pbeWith...`, an unknown OID).
    Scheme,
    /// A key derivation function other than `id-PBKDF2` (RFC 8018 Appendix A.4 allows only PBKDF2 in this version).
    Kdf,
    /// A PBKDF2 salt given as `otherSource` (reserved for future versions, RFC 8018 Appendix A.2).
    SaltSource,
    /// A PBKDF2 pseudorandom function without an implementation here (`hmacWithSHA512-224`, `-256`, an unknown OID).
    Prf,
    /// An encryption scheme or `DEK-Info` name that is not AES-CBC (an unknown OID or name).
    Cipher,
    /// DES, triple DES, RC2 or RC5: legacy ciphers, out of scope (RFC 8018 Appendix B.2 calls them legacy).
    LegacyCipher,
    /// A legacy PEM block whose label has no loader here (for example `DSA PRIVATE KEY`).
    Label,
    /// A legacy `Proc-Type` other than `4,ENCRYPTED`, or headers beyond `Proc-Type` and `DEK-Info`.
    LegacyHeader,
}

/// Why an encrypted key could not be decrypted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CryptError {
    /// The PEM text was refused by pemkit.
    Pem(PemError),
    /// berkit refused the encoding of the `EncryptedPrivateKeyInfo` or its parameters.
    Der(berkit::Error),
    /// Well formed ASN.1 or text that is not the structure asked for.
    Malformed(&'static str),
    /// Recognised and refused (see [`Unsupported`]).
    Unsupported(Unsupported),
    /// The PBKDF2 iteration count exceeds the limit in [`crate::Options::max_iterations`]; nothing was computed.
    /// `requested` is the count the file asked for, saturated at `u64::MAX`.
    IterationLimit {
        /// The iteration count in the file.
        requested: u64,
        /// The limit in force.
        limit: u32,
    },
    /// Wrong password **or** damaged ciphertext: the padding was wrong or the plaintext is no `PrivateKeyInfo`
    /// (or `RSAPrivateKey` or `ECPrivateKey`). The two causes are deliberately one error.
    WrongPassword,
    /// The PEM text holds no encrypted private key block.
    NotEncrypted,
    /// The key was decrypted (the password was right) but the plaintext is refused by pemkit's loader.
    Key(KeyError),
}

impl From<PemError> for CryptError {
    fn from(e: PemError) -> Self {
        Self::Pem(e)
    }
}

impl From<berkit::Error> for CryptError {
    fn from(e: berkit::Error) -> Self {
        Self::Der(e)
    }
}

impl From<KeyError> for CryptError {
    fn from(e: KeyError) -> Self {
        Self::Key(e)
    }
}

impl fmt::Display for Unsupported {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Pbes1 => "PBES1 is not supported",
            Self::Scheme => "not a PBES2 encryption scheme",
            Self::Kdf => "key derivation function other than PBKDF2",
            Self::SaltSource => "PBKDF2 salt source other than a specified octet string",
            Self::Prf => "PBKDF2 pseudorandom function not supported",
            Self::Cipher => "encryption cipher other than AES-CBC",
            Self::LegacyCipher => "legacy cipher (DES, 3DES, RC2, RC5) is out of scope",
            Self::Label => "no loader for this legacy PEM label",
            Self::LegacyHeader => "unsupported legacy PEM header",
        })
    }
}

impl fmt::Display for CryptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pem(e) => write!(f, "PEM: {e}"),
            Self::Der(e) => write!(f, "ASN.1: {e}"),
            Self::Malformed(s) => write!(f, "malformed: {s}"),
            Self::Unsupported(u) => write!(f, "unsupported: {u}"),
            Self::IterationLimit { requested, limit } => write!(
                f,
                "PBKDF2 iteration count {requested} exceeds the limit {limit}"
            ),
            Self::WrongPassword => f.write_str("wrong password or damaged data"),
            Self::NotEncrypted => f.write_str("no encrypted private key block in the PEM text"),
            Self::Key(e) => write!(f, "decrypted, but the key is refused: {e}"),
        }
    }
}

impl core::error::Error for CryptError {}
