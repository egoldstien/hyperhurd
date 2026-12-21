//! Image-digest lookups in `db` and `dbx` (UEFI 2.11 32.4.1.1, 32.5.3.3, Table 32.4).
//!
//! The caller supplies already-parsed hash entries and the image digest with the algorithm that produced it. An entry
//! matches only when its type is the same algorithm and the bytes are equal; a digest is never truncated or re-hashed.
//! Which hash types `dbx` may hold is a point the specification leaves open (32.5.3.3 names SHA-256 only), so this
//! module matches whatever the caller passes and the caller chooses the list (ROADMAP.md, D4).

/// A hash algorithm a signature-list entry type can carry (UEFI 2.11 32.4.1.1: `EFI_CERT_SHA1` to `EFI_CERT_SHA512`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashAlg {
    /// `EFI_CERT_SHA1_GUID`, 20 bytes.
    Sha1,
    /// `EFI_CERT_SHA224_GUID`, 28 bytes.
    Sha224,
    /// `EFI_CERT_SHA256_GUID`, 32 bytes.
    Sha256,
    /// `EFI_CERT_SHA384_GUID`, 48 bytes.
    Sha384,
    /// `EFI_CERT_SHA512_GUID`, 64 bytes.
    Sha512,
}

impl HashAlg {
    /// The digest length in bytes (the data size 32.4.1.1 gives for the entry type, after the 16-byte owner).
    #[must_use]
    pub const fn len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha224 => 28,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    /// Always false: no algorithm has a zero-length digest.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        false
    }
}

/// Why an entry could not be built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The digest is not the length its algorithm requires.
    BadLength {
        /// The algorithm.
        alg: HashAlg,
        /// The length given.
        got: usize,
    },
}

/// One hash entry of a signature list: owner, algorithm and digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HashEntry<'a> {
    owner: [u8; 16],
    alg: HashAlg,
    digest: &'a [u8],
}

impl<'a> HashEntry<'a> {
    /// Build an entry. `owner` is the `SignatureOwner` GUID bytes as stored; `digest` must have the algorithm's length.
    ///
    /// # Errors
    ///
    /// [`Error::BadLength`] when `digest.len()` differs from [`HashAlg::len`].
    pub fn new(owner: [u8; 16], alg: HashAlg, digest: &'a [u8]) -> Result<Self, Error> {
        if digest.len() != alg.len() {
            return Err(Error::BadLength {
                alg,
                got: digest.len(),
            });
        }
        Ok(Self { owner, alg, digest })
    }

    /// The `SignatureOwner` bytes.
    #[must_use]
    pub const fn owner(&self) -> [u8; 16] {
        self.owner
    }

    /// The algorithm.
    #[must_use]
    pub const fn alg(&self) -> HashAlg {
        self.alg
    }

    /// The digest bytes.
    #[must_use]
    pub const fn digest(&self) -> &'a [u8] {
        self.digest
    }
}

/// The entry that matched: its position in the list the caller passed and its owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hit {
    /// Index into the slice searched.
    pub index: usize,
    /// The matching entry's `SignatureOwner` bytes.
    pub owner: [u8; 16],
}

/// Find the first entry equal to `digest` of algorithm `alg`.
#[must_use]
pub fn find(entries: &[HashEntry<'_>], alg: HashAlg, digest: &[u8]) -> Option<Hit> {
    entries
        .iter()
        .enumerate()
        .find(|(_, e)| e.alg == alg && e.digest == digest)
        .map(|(index, e)| Hit {
            index,
            owner: e.owner,
        })
}

/// What the hash lists say about one image digest. Signatures are not considered here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// `dbx` holds the digest: forbidden, whatever `db` says (32.5.3.3, "verification must not succeed").
    Forbidden(Hit),
    /// `db` holds the digest and `dbx` does not.
    Allowed(Hit),
    /// Neither list holds it; a signature may still authorise the image.
    NotFound,
}

/// Decide an image digest against `db` and `dbx`. `dbx` is checked first and wins.
#[must_use]
pub fn decide(
    db: &[HashEntry<'_>],
    dbx: &[HashEntry<'_>],
    alg: HashAlg,
    digest: &[u8],
) -> Decision {
    if let Some(hit) = find(dbx, alg, digest) {
        return Decision::Forbidden(hit);
    }
    match find(db, alg, digest) {
        Some(hit) => Decision::Allowed(hit),
        None => Decision::NotFound,
    }
}
