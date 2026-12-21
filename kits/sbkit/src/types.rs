//! The fifteen signature types of UEFI 2.11 32.4.1.1 and the data size each requires.
//!
//! This module holds names and sizes only. A signature list names its type by GUID; classifying that GUID is `efikit`'s
//! job (`sig.guid.bytes`), and sbkit takes entries already classified, so no GUID bytes appear here. The sizes are the
//! `SignatureSize` of each type minus the 16-byte `SignatureOwner`, i.e. the length of the `SignatureData` that follows
//! the owner. An entry whose data has the wrong length, or whose type the caller could not classify, is **ignored with a
//! reason** and never matched; it is reported, not silently dropped.

/// A signature type named in UEFI 2.11 32.4.1.1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    /// `EFI_CERT_SHA256_GUID`.
    Sha256,
    /// `EFI_CERT_RSA2048_GUID`: the 256-byte modulus.
    Rsa2048,
    /// `EFI_CERT_RSA2048_SHA256_GUID`.
    Rsa2048Sha256,
    /// `EFI_CERT_SHA1_GUID`.
    Sha1,
    /// `EFI_CERT_RSA2048_SHA1_GUID`.
    Rsa2048Sha1,
    /// `EFI_CERT_X509_GUID`: a DER certificate of any length.
    X509,
    /// `EFI_CERT_SHA224_GUID`.
    Sha224,
    /// `EFI_CERT_SHA384_GUID`.
    Sha384,
    /// `EFI_CERT_SHA512_GUID`.
    Sha512,
    /// `EFI_CERT_X509_SHA256_GUID`: a SHA-256 To-Be-Signed hash and a 16-byte `EFI_TIME`.
    X509Sha256,
    /// `EFI_CERT_X509_SHA384_GUID`: a SHA-384 To-Be-Signed hash and a 16-byte `EFI_TIME`.
    X509Sha384,
    /// `EFI_CERT_X509_SHA512_GUID`: a SHA-512 To-Be-Signed hash and a 16-byte `EFI_TIME`.
    X509Sha512,
    /// `EFI_CERT_SM3_GUID`: 32 bytes.
    Sm3,
    /// `EFI_CERT_X509_SM3_GUID`. The specification text is inconsistent about its size: see
    /// [`EntryKind::data_len`] and [`EntryKind::size_is_disputed`].
    X509Sm3,
    /// `EFI_CERT_EXTERNAL_MANAGEMENT_GUID`: a pseudo-signature of one compatibility byte.
    ExternalManagement,
}

impl EntryKind {
    /// All fifteen kinds, in the order 32.4.1.1 defines them.
    pub const ALL: [Self; 15] = [
        Self::Sha256,
        Self::Rsa2048,
        Self::Rsa2048Sha256,
        Self::Sha1,
        Self::Rsa2048Sha1,
        Self::X509,
        Self::Sha224,
        Self::Sha384,
        Self::Sha512,
        Self::X509Sha256,
        Self::X509Sha384,
        Self::X509Sha512,
        Self::Sm3,
        Self::X509Sm3,
        Self::ExternalManagement,
    ];

    /// The exact length of the data after the 16-byte owner, or `None` for [`EntryKind::X509`], whose length is the
    /// certificate's own.
    ///
    /// For [`EntryKind::X509Sm3`] the text prints "16 + 32" while its structure (a 32-byte `EFI_SM3_HASH` and a
    /// 16-byte `EFI_TIME`) is 48 bytes; this returns 48, the structure's size, and
    /// [`EntryKind::size_is_disputed`] is true so a caller can say so.
    #[must_use]
    pub const fn data_len(self) -> Option<usize> {
        match self {
            Self::Sha256 | Self::Sm3 => Some(32),
            Self::Sha1 => Some(20),
            Self::Sha224 => Some(28),
            // A 48-byte digest, or the 32-byte SHA-256 / SM3 hash plus the 16-byte time.
            Self::Sha384 | Self::X509Sha256 | Self::X509Sm3 => Some(48),
            // A 64-byte digest, or a 48-byte hash plus the time.
            Self::Sha512 | Self::X509Sha384 => Some(64),
            Self::X509Sha512 => Some(80),
            Self::Rsa2048 | Self::Rsa2048Sha256 | Self::Rsa2048Sha1 => Some(256),
            Self::ExternalManagement => Some(1),
            Self::X509 => None,
        }
    }

    /// True where the specification text contradicts itself about [`EntryKind::data_len`] (only `X509Sm3`).
    #[must_use]
    pub const fn size_is_disputed(self) -> bool {
        matches!(self, Self::X509Sm3)
    }
}

/// Why an entry was ignored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ignored {
    /// The caller could not classify the entry's type GUID as one of the fifteen.
    UnknownType,
    /// The data is not the length the type requires.
    WrongSize {
        /// The type.
        kind: EntryKind,
        /// The length required ([`EntryKind::data_len`]).
        expected: usize,
        /// The length given.
        got: usize,
    },
    /// An `EFI_CERT_X509_GUID` entry with no data cannot be a certificate.
    EmptyCertificate,
}

/// The outcome of checking one entry's type and size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entry {
    /// The entry has a known type and a size that type allows.
    Usable(EntryKind),
    /// The entry must not be matched, for this reason.
    Ignored(Ignored),
}

/// Check an entry's data length against its type. `kind` is `None` when the caller could not classify the type GUID.
/// `data_len` is the length after the 16-byte owner.
#[must_use]
pub const fn classify_entry(kind: Option<EntryKind>, data_len: usize) -> Entry {
    let Some(kind) = kind else {
        return Entry::Ignored(Ignored::UnknownType);
    };
    match kind.data_len() {
        Some(expected) if expected != data_len => Entry::Ignored(Ignored::WrongSize {
            kind,
            expected,
            got: data_len,
        }),
        None if data_len == 0 => Entry::Ignored(Ignored::EmptyCertificate),
        _ => Entry::Usable(kind),
    }
}
