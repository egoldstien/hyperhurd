//! Post-quantum private keys in PKCS #8: ML-DSA (RFC 9881 §6), ML-KEM (RFC 9935 §6) and SLH-DSA (RFC 9909 §7).
//!
//! The structs hold octets and know no mathematics: whether a seed expands to the expanded key beside it (the
//! "both" consistency check, RFC 9935 §8), whether an expanded key passes the FIPS checks, and whether a
//! `publicKey` belongs to the key are for the crate that does the cryptography (the other agents' ML-KEM and
//! ML-DSA). What is checked here is the encoding the RFCs fix: the identifier, the parameters absent, the tag that
//! says which variant of the `CHOICE` is present (never the length), and the exact length of every octet string.
//!
//! **ML-DSA and ML-KEM** keys are the `CHOICE` `seed [0] OCTET STRING`, `expandedKey OCTET STRING`, `both SEQUENCE
//! { seed, expandedKey }`: [`PqSecret::Seed`], [`PqSecret::Expanded`] and [`PqSecret::Both`]. The seed is 32 octets
//! (ML-DSA) or 64 (ML-KEM, `d || z`). The seed form is the one the RFCs recommend and [`write`](crate::write)
//! produces for it only when the caller holds a seed. **SLH-DSA** keys are the raw `4n` octets
//! `SK.seed || SK.prf || PK.seed || PK.root` straight in the `privateKey` OCTET STRING ([`PqSecret::Raw`]).
//!
//! The PEM label of all of them is `PRIVATE KEY` (RFC 7468 §10), as in the examples of RFC 9881 Appendix C. The
//! key is a new variant of the `non_exhaustive` [`crate::PrivateKey`]: [`PrivateKey::Pq`](crate::PrivateKey::Pq).
//! Before this module these algorithms loaded as [`crate::OtherPrivate`]; they no longer do.

use crate::oids;
use crate::zeroize::zeroize_vec;
use alloc::vec::Vec;
use core::fmt;

/// One SLH-DSA identifier: the last arc under `sigAlgs` (20 to 31 pure, 35 to 46 HashSLH-DSA). RFC 9909 §3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlhDsaSet(u8);

const SLH_NAMES: [&str; 12] = [
    "sha2-128s",
    "sha2-128f",
    "sha2-192s",
    "sha2-192f",
    "sha2-256s",
    "sha2-256f",
    "shake-128s",
    "shake-128f",
    "shake-192s",
    "shake-192f",
    "shake-256s",
    "shake-256f",
];

impl SlhDsaSet {
    /// The set whose identifier ends in `arc` (20 to 31 or 35 to 46), `None` for any other number.
    #[must_use]
    pub const fn from_arc(arc: u8) -> Option<Self> {
        match arc {
            20..=31 | 35..=46 => Some(Self(arc)),
            _ => None,
        }
    }

    /// The last arc of the identifier.
    #[must_use]
    pub const fn arc(self) -> u8 {
        self.0
    }

    /// True for the HashSLH-DSA identifiers (35 to 46).
    #[must_use]
    pub const fn is_hash(self) -> bool {
        self.0 >= 35
    }

    const fn index(self) -> usize {
        (if self.0 >= 35 {
            self.0 - 35
        } else {
            self.0 - 20
        }) as usize
    }

    /// `n`, the hash length in octets: 16, 24 or 32 (RFC 9909 §5¶10: the numbers 128, 192, 256 divided by 8).
    #[must_use]
    pub const fn n(self) -> usize {
        8 + 8 * (1 + (self.index() % 6) / 2)
    }

    /// The name inside the identifier (`sha2-128s`), without `id-slh-dsa-` or the `-with-` pre-hash.
    #[must_use]
    pub const fn name(self) -> &'static str {
        SLH_NAMES[self.index()]
    }
}

/// The post-quantum algorithms of this module.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PqKind {
    /// `id-ml-dsa-44`.
    MlDsa44,
    /// `id-ml-dsa-65`.
    MlDsa65,
    /// `id-ml-dsa-87`.
    MlDsa87,
    /// `id-alg-ml-kem-512`.
    MlKem512,
    /// `id-alg-ml-kem-768`.
    MlKem768,
    /// `id-alg-ml-kem-1024`.
    MlKem1024,
    /// `id-slh-dsa-*` and `id-hash-slh-dsa-*`.
    SlhDsa(SlhDsaSet),
}

/// 2.16.840.1.101.3.4 (`nistAlgorithms`, RFC 9881 §2¶7, RFC 9935 §3¶7), then `sigAlgs` 3 or `kems` 4, then the arc.
const fn oid9(group: u8, arc: u8) -> [u8; 9] {
    [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, group, arc]
}

static OIDS: [[u8; 9]; 6] = [
    oid9(3, 17),
    oid9(3, 18),
    oid9(3, 19),
    oid9(4, 1),
    oid9(4, 2),
    oid9(4, 3),
];

#[allow(clippy::cast_possible_truncation)] // i < 47
static SLH_OIDS: [[u8; 9]; 47] = {
    let mut t = [[0u8; 9]; 47];
    let mut i = 20;
    while i < 47 {
        t[i] = oid9(3, i as u8);
        i += 1;
    }
    t
};

impl PqKind {
    /// The algorithm whose identifier has exactly these OID contents octets.
    #[must_use]
    pub fn from_oid(contents: &[u8]) -> Option<Self> {
        let [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, group, arc] = *contents else {
            return None;
        };
        Some(match (group, arc) {
            (3, 17) => Self::MlDsa44,
            (3, 18) => Self::MlDsa65,
            (3, 19) => Self::MlDsa87,
            (4, 1) => Self::MlKem512,
            (4, 2) => Self::MlKem768,
            (4, 3) => Self::MlKem1024,
            (3, a) => Self::SlhDsa(SlhDsaSet::from_arc(a)?),
            _ => return None,
        })
    }

    /// The OID contents octets.
    #[must_use]
    pub fn oid(self) -> &'static [u8] {
        match self {
            Self::MlDsa44 => &OIDS[0],
            Self::MlDsa65 => &OIDS[1],
            Self::MlDsa87 => &OIDS[2],
            Self::MlKem512 => &OIDS[3],
            Self::MlKem768 => &OIDS[4],
            Self::MlKem1024 => &OIDS[5],
            Self::SlhDsa(s) => &SLH_OIDS[s.arc() as usize],
        }
    }

    /// The octet length of the seed: 32 for ML-DSA (RFC 9881 §6¶5), 64 for ML-KEM (RFC 9935 §6¶5), `None` for SLH-DSA.
    #[must_use]
    pub const fn seed_len(self) -> Option<usize> {
        match self {
            Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87 => Some(32),
            Self::MlKem512 | Self::MlKem768 | Self::MlKem1024 => Some(64),
            Self::SlhDsa(_) => None,
        }
    }

    /// The octet length of the expanded private key: 2560, 4032, 4896 (RFC 9881 §6¶6); 1632, 2400, 3168
    /// (RFC 9935 §6¶6); for SLH-DSA the raw private key of `4n` octets (RFC 9909 §7¶4).
    #[must_use]
    pub const fn expanded_len(self) -> usize {
        match self {
            Self::MlDsa44 => 2560,
            Self::MlDsa65 => 4032,
            Self::MlDsa87 => 4896,
            Self::MlKem512 => 1632,
            Self::MlKem768 => 2400,
            Self::MlKem1024 => 3168,
            Self::SlhDsa(s) => 4 * s.n(),
        }
    }

    /// The octet length of the public key: 1312, 1952, 2592 (RFC 9881 §4¶8); 800, 1184, 1568 (RFC 9935 §4¶6); `2n`
    /// for SLH-DSA (RFC 9909 §5¶10).
    #[must_use]
    pub const fn public_len(self) -> usize {
        match self {
            Self::MlDsa44 => 1312,
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
            Self::MlKem512 => 800,
            Self::MlKem768 => 1184,
            Self::MlKem1024 => 1568,
            Self::SlhDsa(s) => 2 * s.n(),
        }
    }

    /// True for ML-KEM.
    #[must_use]
    pub const fn is_kem(self) -> bool {
        matches!(self, Self::MlKem512 | Self::MlKem768 | Self::MlKem1024)
    }
}

/// The secret part of a post-quantum private key: which variant of the RFC's `CHOICE` was present.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PqSecret {
    /// `seed [0] OCTET STRING`: the seed alone, the form the RFCs recommend.
    Seed(Vec<u8>),
    /// `expandedKey OCTET STRING`: the expanded key alone.
    Expanded(Vec<u8>),
    /// `both SEQUENCE { seed, expandedKey }`.
    Both {
        /// The seed.
        seed: Vec<u8>,
        /// The expanded key.
        expanded: Vec<u8>,
    },
    /// SLH-DSA: the raw `SK.seed || SK.prf || PK.seed || PK.root` (RFC 9909 §7¶4), not a `CHOICE`.
    Raw(Vec<u8>),
}

impl PqSecret {
    /// The seed, when the variant holds one.
    #[must_use]
    pub fn seed(&self) -> Option<&[u8]> {
        match self {
            Self::Seed(s) | Self::Both { seed: s, .. } => Some(s),
            _ => None,
        }
    }

    /// The expanded key (for SLH-DSA the raw key), when the variant holds one.
    #[must_use]
    pub fn expanded(&self) -> Option<&[u8]> {
        match self {
            Self::Expanded(e) | Self::Raw(e) | Self::Both { expanded: e, .. } => Some(e),
            Self::Seed(_) => None,
        }
    }

    fn wipe(&mut self) {
        match self {
            Self::Seed(v) | Self::Expanded(v) | Self::Raw(v) => zeroize_vec(v),
            Self::Both { seed, expanded } => {
                zeroize_vec(seed);
                zeroize_vec(expanded);
            }
        }
    }
}

impl fmt::Debug for PqSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Seed(s) => write!(f, "Seed(<{} octets>)", s.len()),
            Self::Expanded(e) => write!(f, "Expanded(<{} octets>)", e.len()),
            Self::Raw(r) => write!(f, "Raw(<{} octets>)", r.len()),
            Self::Both { seed, expanded } => write!(
                f,
                "Both {{ seed: <{} octets>, expanded: <{} octets> }}",
                seed.len(),
                expanded.len()
            ),
        }
    }
}

/// A post-quantum PKCS #8 private key: the algorithm, the secret in the variant it was encoded in and the optional
/// `publicKey` of a version 1 package (the raw public key octets, [`PqKind::public_len`] of them). `Debug` shows the
/// algorithm and which variant, never an octet; the secret is wiped on drop (best effort, `docs/notes/secrets.md`).
#[derive(Clone)]
pub struct PqPrivate {
    /// Which algorithm.
    pub kind: PqKind,
    /// The secret octets (secret).
    pub secret: PqSecret,
    /// The octets of the `[1] publicKey` BIT STRING, if present. Whether it belongs to the key is the caller's check.
    pub public_key: Option<Vec<u8>>,
}

impl PqPrivate {
    /// Check that the lengths and the variant fit the algorithm: seed, expanded key and public key have the exact
    /// lengths of [`PqKind`], an SLH-DSA key is [`PqSecret::Raw`] and the others are not.
    pub(crate) fn validate(&self) -> Result<(), crate::error::KeyError> {
        use crate::error::KeyError::Invalid;
        let seed_ok = |s: &[u8]| self.kind.seed_len() == Some(s.len());
        let exp_ok = |e: &[u8]| e.len() == self.kind.expanded_len();
        let ok = match &self.secret {
            PqSecret::Seed(s) => seed_ok(s),
            PqSecret::Expanded(e) => self.kind.seed_len().is_some() && exp_ok(e),
            PqSecret::Both { seed, expanded } => seed_ok(seed) && exp_ok(expanded),
            PqSecret::Raw(r) => self.kind.seed_len().is_none() && exp_ok(r),
        };
        if !ok {
            return Err(Invalid(
                "post-quantum private key has the wrong variant or length for its algorithm",
            ));
        }
        if self
            .public_key
            .as_ref()
            .is_some_and(|p| p.len() != self.kind.public_len())
        {
            return Err(Invalid("publicKey has the wrong length for its algorithm"));
        }
        Ok(())
    }
}

impl Drop for PqPrivate {
    fn drop(&mut self) {
        self.secret.wipe();
    }
}

impl fmt::Debug for PqPrivate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let variant = match self.secret {
            PqSecret::Seed(_) => "seed",
            PqSecret::Expanded(_) => "expanded",
            PqSecret::Both { .. } => "both",
            PqSecret::Raw(_) => "raw",
        };
        write!(
            f,
            "PqPrivate {{ algorithm: {:?}, format: {variant}, has_public_key: {}, .. }}",
            oids::dotted(self.kind.oid()),
            self.public_key.is_some()
        )
    }
}
