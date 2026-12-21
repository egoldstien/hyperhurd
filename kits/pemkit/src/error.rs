//! Typed errors. None carries input octets, so no secret reaches an error value or its `Display`.

use core::fmt;

/// Why PEM text was refused. RFC 7468 §2, §3 (Figure 1 and Figure 3); `docs/notes/pem.md`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PemError {
    /// The input is larger than [`crate::pem::MAX_INPUT`].
    TooLarge,
    /// No `-----BEGIN ` line.
    NoBlock,
    /// A line starting `-----BEGIN ` that is not a well-formed boundary (RFC 7468 §2¶3, §3 `preeb`).
    BadBegin,
    /// A label outside the `label` production of RFC 7468 §3¶9.
    BadLabel,
    /// The block has no matching `-----END ` line.
    MissingEnd,
    /// The `-----END ` label differs from the `-----BEGIN ` label (RFC 7468 §2¶2 lets a parser ignore the
    /// difference; this one refuses it).
    LabelMismatch,
    /// A header line (a colon in the body): the legacy PEM of RFC 1421, which RFC 7468 §2¶5 excludes. An
    /// encrypted traditional key (`Proc-Type:`, `DEK-Info:`) ends up here.
    EncapsulatedHeader,
    /// An empty line inside the base64 text, or a line of the wrong shape or length.
    BadLine,
    /// A character outside the base64 alphabet, or `=` anywhere but the end.
    BadBase64,
    /// The base64 length is not a multiple of four, or the padding is wrong.
    BadPadding,
    /// The unused bits of the last base64 character are not zero (RFC 4648 §3.5¶2: a decoder MAY refuse).
    NonCanonical,
    /// Text other than blank lines between two blocks or after the last, in strict mode.
    Garbage,
    /// The base64 text of a block is empty.
    EmptyBody,
}

impl fmt::Display for PemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLarge => "PEM input too large",
            Self::NoBlock => "no PEM block found",
            Self::BadBegin => "malformed PEM BEGIN line",
            Self::BadLabel => "malformed PEM label",
            Self::MissingEnd => "PEM block has no END line",
            Self::LabelMismatch => "PEM BEGIN and END labels differ",
            Self::EncapsulatedHeader => {
                "PEM header lines (legacy encapsulated headers) are not supported"
            }
            Self::BadLine => "malformed base64 line in PEM block",
            Self::BadBase64 => "invalid base64 character in PEM block",
            Self::BadPadding => "invalid base64 length or padding",
            Self::NonCanonical => "non-canonical base64 (nonzero trailing bits)",
            Self::Garbage => "unexpected text between or after PEM blocks",
            Self::EmptyBody => "empty PEM block",
        })
    }
}

impl core::error::Error for PemError {}

/// Why a private key was refused or could not be written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyError {
    /// The PEM text was refused.
    Pem(PemError),
    /// berkit refused the encoding (in the strict default, BER forms are refused here).
    Der(berkit::Error),
    /// The encoding is well formed ASN.1 but not the structure asked for.
    Invalid(&'static str),
    /// Well formed but outside what this crate handles (multi-prime RSA, a curve given as explicit
    /// parameters, a constructed BIT STRING ...).
    Unsupported(&'static str),
    /// The key is encrypted (`ENCRYPTED PRIVATE KEY`, an `EncryptedPrivateKeyInfo`, or a legacy
    /// `Proc-Type: 4,ENCRYPTED` PEM). This crate does not decrypt: ROADMAP row for RFC 8018 PBES2 is open.
    Encrypted,
    /// The PEM text holds no private key block.
    NoKey,
    /// The PEM text holds no public key block (`PUBLIC KEY` or `RSA PUBLIC KEY`).
    NoPublicKey,
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pem(e) => write!(f, "PEM: {e}"),
            Self::Der(e) => write!(f, "ASN.1: {e}"),
            Self::Invalid(s) => write!(f, "invalid structure: {s}"),
            Self::Unsupported(s) => write!(f, "unsupported: {s}"),
            Self::Encrypted => f.write_str("the private key is encrypted; decrypt it first"),
            Self::NoKey => f.write_str("no private key block in the PEM text"),
            Self::NoPublicKey => f.write_str("no public key block in the PEM text"),
        }
    }
}

impl core::error::Error for KeyError {}

impl From<PemError> for KeyError {
    fn from(e: PemError) -> Self {
        Self::Pem(e)
    }
}

impl From<berkit::Error> for KeyError {
    fn from(e: berkit::Error) -> Self {
        Self::Der(e)
    }
}
