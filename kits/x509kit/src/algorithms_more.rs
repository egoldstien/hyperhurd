//! Typed algorithm identifiers and keys beyond RSA and the three NIST curves: the other named curves of RFC 5480,
//! the Edwards, Montgomery and ML-DSA raw keys, RSASSA-PSS parameters, DSA keys, the legacy hash identifiers and a
//! [`SignatureAlgorithm`] view of an [`AlgorithmIdentifier`].
//!
//! Structure only, like [`keys`](crate): nothing here verifies a signature, checks that a point is on a curve or that
//! a prime is prime. [`name`] and the [`Display`](core::fmt::Display) impls are for people and decide nothing. Every
//! object identifier was read from the RFC text recorded in `docs/sources.md`; an identifier this module has no entry
//! for is kept as read (`Unknown`).
//!
//! Offsets in an error count from the first octet of the encoding the failing function was given (the
//! `AlgorithmIdentifier`, the PSS parameters, or the `SubjectPublicKeyInfo`).

use core::fmt;

use berkit::oid::ObjectIdentifier;

use crate::der::{
    LOOSE, content_base, finished, is_context, is_sequence, kids, parse_exact, pull, take,
    unexpected, unsigned,
};
use crate::display::Oid;
use crate::error::{Error, StructureKind};
use crate::keys::{Curve, EcPublicKey, PointForm, RsaPublicKey, offset_in, positive, rebase};
use crate::oids::{self, Known};
use crate::pq::{MlKemLevel, PqAlgorithm, SlhDsaParams};
use crate::spki::{AlgorithmIdentifier, SubjectPublicKeyInfo, algorithm};

const NULL: &[u8] = &[0x05, 0x00];

macro_rules! table {
    ($($konst:ident, $name:literal, [$($arc:expr),*];)*) => {
        $(
            #[doc = $name]
            pub const $konst: &[u64] = &[$($arc),*];
        )*
        /// Every entry of this module's table, in the order of the specifications read.
        pub const TABLE: &[Known] = &[$(Known { name: $name, arcs: $konst }),*];
    };
}

table! {
    ID_MD2, "id-md2", [1, 2, 840, 113_549, 2, 2];
    ID_MD5, "id-md5", [1, 2, 840, 113_549, 2, 5];
    ID_SHA1, "id-sha1", [1, 3, 14, 3, 2, 26];
    ID_SHA224, "id-sha224", [2, 16, 840, 1, 101, 3, 4, 2, 4];
    ID_SHA256, "id-sha256", [2, 16, 840, 1, 101, 3, 4, 2, 1];
    ID_SHA384, "id-sha384", [2, 16, 840, 1, 101, 3, 4, 2, 2];
    ID_SHA512, "id-sha512", [2, 16, 840, 1, 101, 3, 4, 2, 3];
    ID_SHA512_224, "id-sha512-224", [2, 16, 840, 1, 101, 3, 4, 2, 5];
    ID_SHA512_256, "id-sha512-256", [2, 16, 840, 1, 101, 3, 4, 2, 6];
    ID_DSA, "id-dsa", [1, 2, 840, 10040, 4, 1];
    ID_DSA_WITH_SHA1, "id-dsa-with-sha1", [1, 2, 840, 10040, 4, 3];
    ID_DSA_WITH_SHA224, "id-dsa-with-sha224", [2, 16, 840, 1, 101, 3, 4, 3, 1];
    ID_DSA_WITH_SHA256, "id-dsa-with-sha256", [2, 16, 840, 1, 101, 3, 4, 3, 2];
    ECDSA_WITH_SHA1, "ecdsa-with-SHA1", [1, 2, 840, 10045, 4, 1];
    ID_RSASSA_PSS_SHAKE128, "id-RSASSA-PSS-SHAKE128", [1, 3, 6, 1, 5, 5, 7, 6, 30];
    ID_RSASSA_PSS_SHAKE256, "id-RSASSA-PSS-SHAKE256", [1, 3, 6, 1, 5, 5, 7, 6, 31];
    ID_ECDSA_WITH_SHAKE128, "id-ecdsa-with-shake128", [1, 3, 6, 1, 5, 5, 7, 6, 32];
    ID_ECDSA_WITH_SHAKE256, "id-ecdsa-with-shake256", [1, 3, 6, 1, 5, 5, 7, 6, 33];
    ID_ML_DSA_44, "id-ml-dsa-44", [2, 16, 840, 1, 101, 3, 4, 3, 17];
    ID_ML_DSA_65, "id-ml-dsa-65", [2, 16, 840, 1, 101, 3, 4, 3, 18];
    ID_ML_DSA_87, "id-ml-dsa-87", [2, 16, 840, 1, 101, 3, 4, 3, 19];
}

/// The registered name of `oid`: this module's table, the named curves, then [`oids::name`].
#[must_use]
pub fn name(oid: &ObjectIdentifier<'_>) -> Option<&'static str> {
    TABLE
        .iter()
        .chain(CURVE_TABLE)
        .chain(crate::pq::TABLE)
        .find(|k| oids::is(oid, k.arcs))
        .map(|k| k.name)
        .or_else(|| oids::name(oid))
}

// ---------------------------------------------------------------------------------------------------------------
// Named curves. RFC 5480 2.1.1.1. The field size in bits is the number in the curve's name; the octet lengths of a
// point follow SEC1, which was not read (unverified): see `Curve::point_octets`.

macro_rules! curves {
    ($($var:ident, $name:literal, [$($arc:expr),*], $bits:literal;)*) => {
        /// The fifteen curves of RFC 5480 2.1.1.1 with their object identifiers.
        pub const CURVE_TABLE: &[Known] = &[$(Known { name: $name, arcs: &[$($arc),*] }),*];

        /// The named curve `oid` identifies, among the fifteen of RFC 5480 2.1.1.1.
        pub(crate) fn named_curve<'a>(oid: &ObjectIdentifier<'a>) -> Option<Curve<'a>> {
            $( if oids::is(oid, &[$($arc),*]) { return Some(Curve::$var); } )*
            None
        }

        /// The registered name of a curve of RFC 5480 2.1.1.1.
        pub(crate) const fn curve_name(curve: &Curve<'_>) -> Option<&'static str> {
            match curve {
                $( Curve::$var => Some($name), )*
                _ => None,
            }
        }

        const fn curve_bits(curve: &Curve<'_>) -> Option<u32> {
            match curve {
                $( Curve::$var => Some($bits), )*
                _ => None,
            }
        }
    };
}

curves! {
    Secp192r1, "secp192r1", [1, 2, 840, 10045, 3, 1, 1], 192;
    Sect163k1, "sect163k1", [1, 3, 132, 0, 1], 163;
    Sect163r2, "sect163r2", [1, 3, 132, 0, 15], 163;
    Secp224r1, "secp224r1", [1, 3, 132, 0, 33], 224;
    Sect233k1, "sect233k1", [1, 3, 132, 0, 26], 233;
    Sect233r1, "sect233r1", [1, 3, 132, 0, 27], 233;
    Secp256r1, "secp256r1", [1, 2, 840, 10045, 3, 1, 7], 256;
    Sect283k1, "sect283k1", [1, 3, 132, 0, 16], 283;
    Sect283r1, "sect283r1", [1, 3, 132, 0, 17], 283;
    Secp384r1, "secp384r1", [1, 3, 132, 0, 34], 384;
    Sect409k1, "sect409k1", [1, 3, 132, 0, 36], 409;
    Sect409r1, "sect409r1", [1, 3, 132, 0, 37], 409;
    Secp521r1, "secp521r1", [1, 3, 132, 0, 35], 521;
    Sect571k1, "sect571k1", [1, 3, 132, 0, 38], 571;
    Sect571r1, "sect571r1", [1, 3, 132, 0, 39], 571;
}

impl Curve<'_> {
    /// The size in bits of the field, the number in the curve's name; `None` for [`Curve::Unknown`].
    #[must_use]
    pub fn field_bits(&self) -> Option<u32> {
        curve_bits(self)
    }

    /// The octet length of an `ECPoint` of this curve in `form`: `1 + ceil(bits / 8)` compressed and
    /// `1 + 2 * ceil(bits / 8)` uncompressed. **Unverified**: the arithmetic is SEC1's, which was not read; RFC 5480
    /// 2.2 gives the form octets but no length. `None` for [`Curve::Unknown`].
    #[must_use]
    pub fn point_octets(&self, form: PointForm) -> Option<usize> {
        let element = usize::try_from(self.field_bits()?.div_ceil(8)).ok()?;
        Some(match form {
            PointForm::Compressed => 1 + element,
            PointForm::Uncompressed => 1 + 2 * element,
        })
    }
}

impl EcPublicKey<'_> {
    /// Whether the point has the length [`Curve::point_octets`] gives for its curve and form; `None` when the curve
    /// is unknown. The length rule is unverified (see there).
    #[must_use]
    pub fn point_length_matches_curve(&self) -> Option<bool> {
        Some(self.curve.point_octets(self.form)? == self.point.len())
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Hash identifiers.

/// A one-way hash function named by an `AlgorithmIdentifier`: the legacy MD2, MD5 and SHA-1, the SHA-2 family of
/// RFC 4055 2.1, RFC 5758 2 and RFC 8017 B.1, and the SHAKEs that RFC 8692 builds into its signature identifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum HashAlgorithm<'a> {
    /// `id-md2` (legacy, display only).
    Md2,
    /// `id-md5` (legacy, display only).
    Md5,
    /// `id-sha1`.
    Sha1,
    /// `id-sha224`.
    Sha224,
    /// `id-sha256`.
    Sha256,
    /// `id-sha384`.
    Sha384,
    /// `id-sha512`.
    Sha512,
    /// `id-sha512-224`.
    Sha512_224,
    /// `id-sha512-256`.
    Sha512_256,
    /// SHAKE128 as RFC 8692 uses it (32 octet output); no standalone identifier is read.
    Shake128,
    /// SHAKE256 as RFC 8692 uses it (64 octet output).
    Shake256,
    /// An object identifier this module has no hash for.
    Unknown(ObjectIdentifier<'a>),
}

const HASH_OIDS: &[(HashAlgorithm<'static>, &[u64], &str)] = &[
    (HashAlgorithm::Md2, ID_MD2, "md2"),
    (HashAlgorithm::Md5, ID_MD5, "md5"),
    (HashAlgorithm::Sha1, ID_SHA1, "sha1"),
    (HashAlgorithm::Sha224, ID_SHA224, "sha224"),
    (HashAlgorithm::Sha256, ID_SHA256, "sha256"),
    (HashAlgorithm::Sha384, ID_SHA384, "sha384"),
    (HashAlgorithm::Sha512, ID_SHA512, "sha512"),
    (HashAlgorithm::Sha512_224, ID_SHA512_224, "sha512-224"),
    (HashAlgorithm::Sha512_256, ID_SHA512_256, "sha512-256"),
];

impl<'a> HashAlgorithm<'a> {
    /// The hash `oid` names, or [`HashAlgorithm::Unknown`] holding it.
    #[must_use]
    pub fn from_oid(oid: ObjectIdentifier<'a>) -> Self {
        for (hash, arcs, _) in HASH_OIDS {
            if oids::is(&oid, arcs) {
                return *hash;
            }
        }
        Self::Unknown(oid)
    }

    /// Read a hash `AlgorithmIdentifier`. The parameters are `NULL` or absent for the SHA family (RFC 4055 2.1: all
    /// implementations MUST accept both; RFC 8017 B.1) and `NULL` for MD2 and MD5 (RFC 8017 B.1 paragraph 13).
    /// An unknown hash is returned as [`HashAlgorithm::Unknown`] whatever its parameters.
    ///
    /// # Errors
    ///
    /// [`StructureKind::KeyParameters`] for parameters the rule refuses.
    pub fn from_identifier(alg: &AlgorithmIdentifier<'a>) -> Result<Self, Error> {
        let hash = Self::from_oid(alg.oid);
        let rule = match hash {
            HashAlgorithm::Unknown(_) => Rule::Any,
            HashAlgorithm::Md2 | HashAlgorithm::Md5 => Rule::NullRequired,
            _ => Rule::NullOrAbsent,
        };
        rule.check(alg)?;
        Ok(hash)
    }

    /// The registered name, `None` for [`HashAlgorithm::Unknown`].
    #[must_use]
    pub fn name(&self) -> Option<&'static str> {
        match self {
            Self::Shake128 => Some("shake128"),
            Self::Shake256 => Some("shake256"),
            Self::Unknown(_) => None,
            other => HASH_OIDS
                .iter()
                .find(|(h, _, _)| h == other)
                .map(|(_, _, n)| *n),
        }
    }

    /// The length of the digest in octets. SHA-224 to SHA-512 are read from RFC 5758 2 (bits), SHAKE128 and SHAKE256
    /// from RFC 8692 4.1.1 (32 and 64); SHA-1 is 20 (RFC 4055 3.1: the default `saltLength` 20 is the SHA-1 digest,
    /// inferred); SHA-512/224 and SHA-512/256 are 28 and 32 from their names (unverified). `None` for MD2, MD5 and
    /// unknown hashes.
    #[must_use]
    pub const fn output_octets(&self) -> Option<usize> {
        match self {
            Self::Sha1 => Some(20),
            Self::Sha224 | Self::Sha512_224 => Some(28),
            Self::Sha256 | Self::Sha512_256 | Self::Shake128 => Some(32),
            Self::Sha384 => Some(48),
            Self::Sha512 | Self::Shake256 => Some(64),
            Self::Md2 | Self::Md5 | Self::Unknown(_) => None,
        }
    }

    /// True for the seven hashes RFC 8017 A.2.1 allows in RSASSA-PSS parameters (`OAEP-PSSDigestAlgorithms`).
    #[must_use]
    pub const fn allowed_in_pss(&self) -> bool {
        matches!(
            self,
            Self::Sha1
                | Self::Sha224
                | Self::Sha256
                | Self::Sha384
                | Self::Sha512
                | Self::Sha512_224
                | Self::Sha512_256
        )
    }
}

impl fmt::Display for HashAlgorithm<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.name(), self) {
            (Some(n), _) => f.write_str(n),
            (None, Self::Unknown(oid)) => write!(f, "unknown hash {}", Oid(*oid)),
            (None, _) => f.write_str("unknown hash"),
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Parameter rules and errors.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rule {
    Any,
    Absent,
    NullRequired,
    NullOrAbsent,
    /// RSASSA-PSS parameters; their own decoder checks them.
    PssPresent,
}

impl Rule {
    fn check(self, alg: &AlgorithmIdentifier<'_>) -> Result<(), Error> {
        let ok = match (self, alg.parameters) {
            (Self::Any | Self::NullOrAbsent | Self::Absent, None)
            | (Self::Any | Self::PssPresent, Some(_)) => true,
            (Self::NullRequired | Self::NullOrAbsent, Some(p)) => p == NULL,
            _ => false,
        };
        if ok {
            Ok(())
        } else {
            Err(parameters_error(alg))
        }
    }
}

fn parameters_error(alg: &AlgorithmIdentifier<'_>) -> Error {
    let at = alg
        .parameters
        .map_or(alg.encoding.len(), |p| offset_in(alg.encoding, p));
    Error::structure(StructureKind::KeyParameters, at)
}

fn shift(err: Error, base: usize) -> Error {
    rebase(err, base)
}

// ---------------------------------------------------------------------------------------------------------------
// RSASSA-PSS parameters. RFC 4055 3.1, RFC 8017 A.2.3.

/// The mask generation function of RSASSA-PSS parameters. RFC 4055 2.2, RFC 8017 A.2.1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum MaskGen<'a> {
    /// `id-mgf1` with the hash its parameters name.
    Mgf1(HashAlgorithm<'a>),
    /// Another object identifier, kept as read.
    Other(ObjectIdentifier<'a>),
}

/// Why `RSASSA-PSS-params` break a rule the RFCs state. Decoding reports structure; these are the rules on top.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PssViolation {
    /// The hash is not one of `OAEP-PSSDigestAlgorithms` (RFC 8017 A.2.3, RFC 4055 3.1).
    UnsupportedHash,
    /// The mask generation function is not MGF1 (RFC 8017 A.2.3, RFC 4055 2.2).
    UnsupportedMaskGen,
    /// The hash inside MGF1 is not one of `OAEP-PSSDigestAlgorithms` (RFC 4055 2.2).
    UnsupportedMaskHash,
    /// `trailerField` is not 1 (RFC 4055 3.1, RFC 8017 A.2.3).
    Trailer,
    /// Signature parameters differ from the key's in hash, mask generation function or trailer
    /// (RFC 4055 3.3 case 3).
    KeyMismatch,
    /// The signature's `saltLength` is smaller than the key's (RFC 4055 3.3 case 3).
    SaltTooShort,
}

/// `RSASSA-PSS-params` with the defaults filled in: SHA-1, MGF1 with SHA-1, salt 20, trailer 1.
///
/// A component that is present and equal to its default is accepted: RFC 4055 3.1 says validators MUST accept both
/// forms of `hashAlgorithm`, `maskGenAlgorithm` and `trailerField`, although DER (X.690 11.5) would forbid
/// encoding a default. `saltLength` is not restricted to the hash length (RFC 4055 3.1: a different value may be
/// used for each signature).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PssParams<'a> {
    /// `hashAlgorithm`.
    pub hash: HashAlgorithm<'a>,
    /// `maskGenAlgorithm`.
    pub mask_gen: MaskGen<'a>,
    /// `saltLength`, in octets.
    pub salt_length: u64,
    /// `trailerField` (1 is the only value the RFCs allow; others decode and fail [`check`](Self::check)).
    pub trailer_field: u64,
    /// The complete encoding of the `SEQUENCE`.
    pub encoding: &'a [u8],
}

impl<'a> PssParams<'a> {
    /// Read the encoding of `RSASSA-PSS-params`: one `SEQUENCE` whose optional `[0]` to `[3]` components, each an
    /// explicit tag (RFC 4055 6 and RFC 8017 C: `EXPLICIT TAGS`), appear in that order.
    ///
    /// # Errors
    ///
    /// The structure and DER errors of the walk; [`StructureKind::KeyParameters`] for a hash or MGF1 identifier whose
    /// own parameters are wrong (an MGF1 with no hash, a hash with parameters other than `NULL`);
    /// [`StructureKind::IntegerRange`] for a negative or huge `saltLength`.
    pub fn decode(encoding: &'a [u8]) -> Result<Self, Error> {
        let top = parse_exact(encoding, &LOOSE)?;
        if !is_sequence(&top) {
            return Err(unexpected(&top));
        }
        let mut params = Self {
            hash: HashAlgorithm::Sha1,
            mask_gen: MaskGen::Mgf1(HashAlgorithm::Sha1),
            salt_length: 20,
            trailer_field: 1,
            encoding: top.encoding(),
        };
        let mut it = kids(&top);
        let mut current = pull(&mut it)?;
        for number in 0..4u64 {
            let Some(field) = current else { break };
            if !is_context(&field, number, true) {
                continue;
            }
            let base = content_base(&field);
            let inner = parse_exact(field.content(), &LOOSE).map_err(|e| shift(e, base))?;
            match number {
                0 => {
                    let alg = algorithm(&inner).map_err(|e| shift(e, base))?;
                    params.hash =
                        HashAlgorithm::from_identifier(&alg).map_err(|e| shift(e, base))?;
                }
                1 => {
                    let alg = algorithm(&inner).map_err(|e| shift(e, base))?;
                    params.mask_gen = mask_gen(&alg).map_err(|e| shift(e, base))?;
                }
                2 => params.salt_length = unsigned(&inner).map_err(|e| shift(e, base))?,
                _ => params.trailer_field = unsigned(&inner).map_err(|e| shift(e, base))?,
            }
            current = pull(&mut it)?;
        }
        if let Some(extra) = current {
            return Err(unexpected(&extra));
        }
        Ok(params)
    }

    /// The rules of RFC 8017 A.2.3 and RFC 4055 2.2 and 3.1 on the parameters of one signature or key: the hash and
    /// the hash inside MGF1 are among the seven allowed, the mask generation function is MGF1, the trailer is 1.
    ///
    /// # Errors
    ///
    /// The first [`PssViolation`] found.
    pub fn check(&self) -> Result<(), PssViolation> {
        if !self.hash.allowed_in_pss() {
            return Err(PssViolation::UnsupportedHash);
        }
        match self.mask_gen {
            MaskGen::Mgf1(h) if h.allowed_in_pss() => {}
            MaskGen::Mgf1(_) => return Err(PssViolation::UnsupportedMaskHash),
            MaskGen::Other(_) => return Err(PssViolation::UnsupportedMaskGen),
        }
        if self.trailer_field != 1 {
            return Err(PssViolation::Trailer);
        }
        Ok(())
    }

    /// Whether the hash inside MGF1 is the message hash, which RFC 4055 3.1 strongly recommends and RFC 8017 A.2.3
    /// recommends. Advisory: [`check`](Self::check) does not require it.
    #[must_use]
    pub fn mgf_hash_matches_hash(&self) -> bool {
        self.mask_gen == MaskGen::Mgf1(self.hash)
    }

    /// Whether `saltLength` is the digest length of the hash, the value RFC 4055 3.1 recommends; `None` when the
    /// hash has no known length. Advisory.
    #[must_use]
    pub fn salt_is_hash_length(&self) -> Option<bool> {
        let n = self.hash.output_octets()?;
        Some(u64::try_from(n).ok() == Some(self.salt_length))
    }

    /// RFC 4055 3.3, third case: these are the parameters of a signature made with a key whose `id-RSASSA-PSS`
    /// algorithm identifier carried `key`. Everything but `saltLength` must match, and the signature's
    /// `saltLength` must be at least the key's. (The other two cases, key `rsaEncryption` or key parameters absent,
    /// need no validation: do not call this.)
    ///
    /// # Errors
    ///
    /// [`PssViolation::KeyMismatch`] or [`PssViolation::SaltTooShort`].
    pub fn satisfies_key(&self, key: &PssParams<'_>) -> Result<(), PssViolation> {
        if self.hash != key.hash
            || self.mask_gen != key.mask_gen
            || self.trailer_field != key.trailer_field
        {
            return Err(PssViolation::KeyMismatch);
        }
        if self.salt_length < key.salt_length {
            return Err(PssViolation::SaltTooShort);
        }
        Ok(())
    }
}

fn mask_gen<'a>(alg: &AlgorithmIdentifier<'a>) -> Result<MaskGen<'a>, Error> {
    if !oids::is(&alg.oid, oids::ID_MGF1) {
        return Ok(MaskGen::Other(alg.oid));
    }
    let Some(p) = alg.parameters else {
        return Err(parameters_error(alg));
    };
    let base = offset_in(alg.encoding, p);
    let inner = parse_exact(p, &LOOSE).map_err(|e| shift(e, base))?;
    let hash = algorithm(&inner).map_err(|e| shift(e, base))?;
    HashAlgorithm::from_identifier(&hash)
        .map(MaskGen::Mgf1)
        .map_err(|e| shift(e, base))
}

// ---------------------------------------------------------------------------------------------------------------
// Signature algorithms.

/// The ML-DSA parameter set. RFC 9881 2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MlDsaLevel {
    /// `id-ml-dsa-44`.
    L44,
    /// `id-ml-dsa-65`.
    L65,
    /// `id-ml-dsa-87`.
    L87,
}

impl MlDsaLevel {
    /// The octet length of the public key: 1312, 1952 or 2592 (RFC 9881 4).
    #[must_use]
    pub const fn public_key_octets(self) -> usize {
        match self {
            Self::L44 => 1312,
            Self::L65 => 1952,
            Self::L87 => 2592,
        }
    }
}

/// The public key algorithm a signature algorithm or a key belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyType<'a> {
    /// `rsaEncryption`.
    Rsa,
    /// `id-RSASSA-PSS`, `id-RSASSA-PSS-SHAKE128` or `id-RSASSA-PSS-SHAKE256`: an RSA key tied to PSS.
    RsaPss,
    /// `id-dsa`.
    Dsa,
    /// `id-ecPublicKey`. The curve is known from a key, never from an ECDSA signature identifier.
    Ec {
        /// The `namedCurve`, when the parameters of a key gave one.
        curve: Option<Curve<'a>>,
    },
    /// `id-Ed25519`.
    Ed25519,
    /// `id-Ed448`.
    Ed448,
    /// `id-X25519`.
    X25519,
    /// `id-X448`.
    X448,
    /// `id-ml-dsa-*`.
    MlDsa(MlDsaLevel),
    /// `id-alg-ml-kem-*` (RFC 9935): a key encapsulation key, never a signature key.
    MlKem(MlKemLevel),
    /// `id-slh-dsa-*` and `id-hash-slh-dsa-*` (RFC 9909).
    SlhDsa(SlhDsaParams),
    /// `id-alg-hss-lms-hashsig` (RFC 9802 4.1).
    Hss,
    /// `id-alg-xmss-hashsig` (RFC 9802 4.2).
    Xmss,
    /// `id-alg-xmssmt-hashsig` (RFC 9802 4.3).
    XmssMt,
}

/// The padding of an RSA signature scheme.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Padding {
    /// RSASSA-PKCS1-v1_5 (RFC 3279 2.2.1, RFC 4055 5).
    Pkcs1v15,
    /// RSASSA-PSS (RFC 4055 3, RFC 8017 A.2.3).
    Pss,
}

/// What a signature `AlgorithmIdentifier` says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignatureScheme<'a> {
    /// RSA with PKCS #1 v1.5 padding and a hash (the `xxxWithRSAEncryption` identifiers).
    RsaPkcs1 {
        /// The hash.
        hash: HashAlgorithm<'a>,
    },
    /// `id-RSASSA-PSS` with its parameters (RFC 4055 3.1: they MUST be present in a signature algorithm).
    RsaPss(PssParams<'a>),
    /// `id-RSASSA-PSS-SHAKE128` or `-SHAKE256` (RFC 8692): hash, MGF, salt and trailer are fixed by the identifier.
    RsaPssShake {
        /// SHAKE128 or SHAKE256.
        hash: HashAlgorithm<'a>,
    },
    /// DSA with a hash (RFC 3279 2.2.2, RFC 5758 3.1).
    Dsa {
        /// The hash.
        hash: HashAlgorithm<'a>,
    },
    /// ECDSA with a hash (RFC 3279, RFC 5758 3.2, RFC 8692 4.1.2). The curve is the issuer key's.
    Ecdsa {
        /// The hash.
        hash: HashAlgorithm<'a>,
    },
    /// `id-Ed25519` (RFC 8410 6).
    Ed25519,
    /// `id-Ed448` (RFC 8410 6).
    Ed448,
    /// `id-ml-dsa-*` (RFC 9881 3).
    MlDsa(MlDsaLevel),
    /// `id-slh-dsa-*` and `id-hash-slh-dsa-*` (RFC 9909 3 and 4): the parameter set says whether it is pure or
    /// HashSLH-DSA and with which pre-hash.
    SlhDsa(SlhDsaParams),
    /// `id-alg-hss-lms-hashsig` (RFC 9802 7.1): a stateful hash-based signature over the whole message.
    Hss,
    /// `id-alg-xmss-hashsig` (RFC 9802 7.2).
    Xmss,
    /// `id-alg-xmssmt-hashsig` (RFC 9802 7.3).
    XmssMt,
    /// An algorithm this module has no entry for; the identifier is kept in [`SignatureAlgorithm::identifier`].
    Unknown,
}

#[derive(Clone, Copy)]
enum Kind {
    RsaPkcs1(HashAlgorithm<'static>),
    RsaPss,
    RsaPssShake(HashAlgorithm<'static>),
    Dsa(HashAlgorithm<'static>),
    Ecdsa(HashAlgorithm<'static>),
    Ed25519,
    Ed448,
    MlDsa(MlDsaLevel),
}

struct Entry {
    arcs: &'static [u64],
    kind: Kind,
    rule: Rule,
}

use HashAlgorithm as H;

const SIGNATURES: &[Entry] = &[
    Entry {
        arcs: oids::MD2_WITH_RSA_ENCRYPTION,
        kind: Kind::RsaPkcs1(H::Md2),
        rule: Rule::NullRequired,
    },
    Entry {
        arcs: oids::MD5_WITH_RSA_ENCRYPTION,
        kind: Kind::RsaPkcs1(H::Md5),
        rule: Rule::NullRequired,
    },
    Entry {
        arcs: oids::SHA1_WITH_RSA_ENCRYPTION,
        kind: Kind::RsaPkcs1(H::Sha1),
        rule: Rule::NullRequired,
    },
    Entry {
        arcs: oids::SHA224_WITH_RSA_ENCRYPTION,
        kind: Kind::RsaPkcs1(H::Sha224),
        rule: Rule::NullOrAbsent,
    },
    Entry {
        arcs: oids::SHA256_WITH_RSA_ENCRYPTION,
        kind: Kind::RsaPkcs1(H::Sha256),
        rule: Rule::NullOrAbsent,
    },
    Entry {
        arcs: oids::SHA384_WITH_RSA_ENCRYPTION,
        kind: Kind::RsaPkcs1(H::Sha384),
        rule: Rule::NullOrAbsent,
    },
    Entry {
        arcs: oids::SHA512_WITH_RSA_ENCRYPTION,
        kind: Kind::RsaPkcs1(H::Sha512),
        rule: Rule::NullOrAbsent,
    },
    Entry {
        arcs: oids::SHA512_224_WITH_RSA_ENCRYPTION,
        kind: Kind::RsaPkcs1(H::Sha512_224),
        rule: Rule::NullRequired,
    },
    Entry {
        arcs: oids::SHA512_256_WITH_RSA_ENCRYPTION,
        kind: Kind::RsaPkcs1(H::Sha512_256),
        rule: Rule::NullRequired,
    },
    Entry {
        arcs: oids::ID_RSASSA_PSS,
        kind: Kind::RsaPss,
        rule: Rule::PssPresent,
    },
    Entry {
        arcs: ID_RSASSA_PSS_SHAKE128,
        kind: Kind::RsaPssShake(H::Shake128),
        rule: Rule::Absent,
    },
    Entry {
        arcs: ID_RSASSA_PSS_SHAKE256,
        kind: Kind::RsaPssShake(H::Shake256),
        rule: Rule::Absent,
    },
    Entry {
        arcs: ID_DSA_WITH_SHA1,
        kind: Kind::Dsa(H::Sha1),
        rule: Rule::Absent,
    },
    Entry {
        arcs: ID_DSA_WITH_SHA224,
        kind: Kind::Dsa(H::Sha224),
        rule: Rule::Absent,
    },
    Entry {
        arcs: ID_DSA_WITH_SHA256,
        kind: Kind::Dsa(H::Sha256),
        rule: Rule::Absent,
    },
    Entry {
        arcs: ECDSA_WITH_SHA1,
        kind: Kind::Ecdsa(H::Sha1),
        rule: Rule::Absent,
    },
    Entry {
        arcs: oids::ECDSA_WITH_SHA224,
        kind: Kind::Ecdsa(H::Sha224),
        rule: Rule::Absent,
    },
    Entry {
        arcs: oids::ECDSA_WITH_SHA256,
        kind: Kind::Ecdsa(H::Sha256),
        rule: Rule::Absent,
    },
    Entry {
        arcs: oids::ECDSA_WITH_SHA384,
        kind: Kind::Ecdsa(H::Sha384),
        rule: Rule::Absent,
    },
    Entry {
        arcs: oids::ECDSA_WITH_SHA512,
        kind: Kind::Ecdsa(H::Sha512),
        rule: Rule::Absent,
    },
    Entry {
        arcs: ID_ECDSA_WITH_SHAKE128,
        kind: Kind::Ecdsa(H::Shake128),
        rule: Rule::Absent,
    },
    Entry {
        arcs: ID_ECDSA_WITH_SHAKE256,
        kind: Kind::Ecdsa(H::Shake256),
        rule: Rule::Absent,
    },
    Entry {
        arcs: oids::ID_ED25519,
        kind: Kind::Ed25519,
        rule: Rule::Absent,
    },
    Entry {
        arcs: oids::ID_ED448,
        kind: Kind::Ed448,
        rule: Rule::Absent,
    },
    Entry {
        arcs: ID_ML_DSA_44,
        kind: Kind::MlDsa(MlDsaLevel::L44),
        rule: Rule::Absent,
    },
    Entry {
        arcs: ID_ML_DSA_65,
        kind: Kind::MlDsa(MlDsaLevel::L65),
        rule: Rule::Absent,
    },
    Entry {
        arcs: ID_ML_DSA_87,
        kind: Kind::MlDsa(MlDsaLevel::L87),
        rule: Rule::Absent,
    },
];

/// A typed view of a signature `AlgorithmIdentifier`: hash, key type, padding and, for `EdDSA`, the curve.
///
/// [`from_identifier`](Self::from_identifier) enforces the parameter rule of the identifier's own RFC: absent for
/// DSA, ECDSA, `EdDSA`, ML-DSA and the SHAKE identifiers (RFC 3279 2.2.2, RFC 5758 3.1 and 3.2, RFC 8410 6, RFC 9881 3,
/// RFC 8692 3); `NULL` for MD2, MD5 and SHA-1 with RSA (RFC 3279 2.2.1) and for the two SHA-512/t identifiers
/// (RFC 8017 C); `NULL` or absent for SHA-224 to SHA-512 with RSA (RFC 4055 5: MUST be `NULL`, MUST accept absent);
/// present and RSASSA-PSS-params for `id-RSASSA-PSS`. An identifier not in the table is
/// [`SignatureScheme::Unknown`] with the identifier preserved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignatureAlgorithm<'a> {
    /// The identifier as read.
    pub identifier: AlgorithmIdentifier<'a>,
    /// What it means.
    pub scheme: SignatureScheme<'a>,
}

impl<'a> SignatureAlgorithm<'a> {
    /// Classify `identifier`.
    ///
    /// # Errors
    ///
    /// [`StructureKind::KeyParameters`] when the parameters break the rule for a known algorithm; the errors of
    /// [`PssParams::decode`] for `id-RSASSA-PSS`. Offsets count from the first octet of `identifier.encoding`.
    pub fn from_identifier(identifier: AlgorithmIdentifier<'a>) -> Result<Self, Error> {
        let Some(entry) = SIGNATURES
            .iter()
            .find(|e| oids::is(&identifier.oid, e.arcs))
        else {
            // RFC 9909 4 paragraph 5, RFC 9802 7 paragraph 1: the parameters MUST be absent.
            let scheme = match PqAlgorithm::from_oid(&identifier.oid) {
                Some(PqAlgorithm::SlhDsa(p)) => SignatureScheme::SlhDsa(p),
                Some(PqAlgorithm::Hss) => SignatureScheme::Hss,
                Some(PqAlgorithm::Xmss) => SignatureScheme::Xmss,
                Some(PqAlgorithm::XmssMt) => SignatureScheme::XmssMt,
                _ => SignatureScheme::Unknown,
            };
            if scheme != SignatureScheme::Unknown {
                Rule::Absent.check(&identifier)?;
            }
            return Ok(Self { identifier, scheme });
        };
        entry.rule.check(&identifier)?;
        let scheme = match entry.kind {
            Kind::RsaPkcs1(hash) => SignatureScheme::RsaPkcs1 { hash },
            Kind::RsaPssShake(hash) => SignatureScheme::RsaPssShake { hash },
            Kind::Dsa(hash) => SignatureScheme::Dsa { hash },
            Kind::Ecdsa(hash) => SignatureScheme::Ecdsa { hash },
            Kind::Ed25519 => SignatureScheme::Ed25519,
            Kind::Ed448 => SignatureScheme::Ed448,
            Kind::MlDsa(l) => SignatureScheme::MlDsa(l),
            Kind::RsaPss => {
                let p = identifier.parameters.unwrap_or(&[]);
                let base = offset_in(identifier.encoding, p);
                SignatureScheme::RsaPss(PssParams::decode(p).map_err(|e| shift(e, base))?)
            }
        };
        Ok(Self { identifier, scheme })
    }

    /// The hash, `None` for `EdDSA`, ML-DSA and unknown algorithms (the hash is part of the algorithm).
    #[must_use]
    pub fn hash(&self) -> Option<HashAlgorithm<'a>> {
        match self.scheme {
            SignatureScheme::RsaPkcs1 { hash }
            | SignatureScheme::RsaPssShake { hash }
            | SignatureScheme::Dsa { hash }
            | SignatureScheme::Ecdsa { hash } => Some(hash),
            SignatureScheme::RsaPss(p) => Some(p.hash),
            _ => None,
        }
    }

    /// The key type that makes these signatures; `None` when unknown.
    #[must_use]
    pub fn key_type(&self) -> Option<KeyType<'a>> {
        Some(match self.scheme {
            SignatureScheme::RsaPkcs1 { .. } => KeyType::Rsa,
            SignatureScheme::RsaPss(_) | SignatureScheme::RsaPssShake { .. } => KeyType::RsaPss,
            SignatureScheme::Dsa { .. } => KeyType::Dsa,
            SignatureScheme::Ecdsa { .. } => KeyType::Ec { curve: None },
            SignatureScheme::Ed25519 => KeyType::Ed25519,
            SignatureScheme::Ed448 => KeyType::Ed448,
            SignatureScheme::MlDsa(l) => KeyType::MlDsa(l),
            SignatureScheme::SlhDsa(p) => KeyType::SlhDsa(p),
            SignatureScheme::Hss => KeyType::Hss,
            SignatureScheme::Xmss => KeyType::Xmss,
            SignatureScheme::XmssMt => KeyType::XmssMt,
            SignatureScheme::Unknown => return None,
        })
    }

    /// The RSA padding, `None` for every non-RSA scheme.
    #[must_use]
    pub const fn padding(&self) -> Option<Padding> {
        match self.scheme {
            SignatureScheme::RsaPkcs1 { .. } => Some(Padding::Pkcs1v15),
            SignatureScheme::RsaPss(_) | SignatureScheme::RsaPssShake { .. } => Some(Padding::Pss),
            _ => None,
        }
    }

    /// The curve the identifier fixes: `curve25519` or `curve448` for `EdDSA` (RFC 8410 3), `None` otherwise (an ECDSA
    /// identifier names a hash, never a curve).
    #[must_use]
    pub const fn fixed_curve(&self) -> Option<&'static str> {
        match self.scheme {
            SignatureScheme::Ed25519 => Some("curve25519"),
            SignatureScheme::Ed448 => Some("curve448"),
            _ => None,
        }
    }

    /// The registered name of the algorithm identifier (display only).
    #[must_use]
    pub fn name(&self) -> Option<&'static str> {
        name(&self.identifier.oid)
    }
}

impl fmt::Display for SignatureAlgorithm<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(n) => f.write_str(n),
            None => write!(f, "{}", Oid(self.identifier.oid)),
        }
    }
}

impl<'a> AlgorithmIdentifier<'a> {
    /// Read a stand-alone DER `AlgorithmIdentifier`: exactly one element. Offsets count from its first octet.
    ///
    /// # Errors
    ///
    /// [`Error::Der`] for an encoding berkit refuses, [`Error::Structure`] for the wrong elements.
    pub fn decode(encoding: &'a [u8]) -> Result<Self, Error> {
        algorithm(&parse_exact(encoding, &LOOSE)?)
    }

    /// The typed signature view of this identifier. See [`SignatureAlgorithm::from_identifier`].
    ///
    /// # Errors
    ///
    /// As [`SignatureAlgorithm::from_identifier`].
    pub fn signature_algorithm(&self) -> Result<SignatureAlgorithm<'a>, Error> {
        SignatureAlgorithm::from_identifier(*self)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Keys.

/// The kind of a key that is a raw byte string of one fixed length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RawKeyKind {
    /// `id-Ed25519`: 32 octets (RFC 8032 5.1.5).
    Ed25519,
    /// `id-Ed448`: 57 octets (RFC 8032 5.2.5).
    Ed448,
    /// `id-X25519`: 32 octets (RFC 7748 5, the u-coordinate).
    X25519,
    /// `id-X448`: 56 octets (RFC 7748 5, the u-coordinate).
    X448,
    /// `id-ml-dsa-*`: 1312, 1952 or 2592 octets (RFC 9881 4).
    MlDsa(MlDsaLevel),
}

impl RawKeyKind {
    /// The octet length the public key must have.
    #[must_use]
    pub const fn key_octets(self) -> usize {
        match self {
            Self::Ed25519 | Self::X25519 => 32,
            Self::Ed448 => 57,
            Self::X448 => 56,
            Self::MlDsa(l) => l.public_key_octets(),
        }
    }
}

/// A public key that is the raw byte string of the algorithm. RFC 8410 4, RFC 9881 4.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RawKey<'a> {
    /// Which algorithm.
    pub kind: RawKeyKind,
    /// The key octets, exactly [`RawKeyKind::key_octets`] of them. Not validated beyond length.
    pub key: &'a [u8],
}

/// DSA domain parameters, the three `INTEGER`s of `Dss-Parms`. RFC 3279 2.3.2. Contents as encoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DsaParameters<'a> {
    /// `p`.
    pub p: &'a [u8],
    /// `q`.
    pub q: &'a [u8],
    /// `g`.
    pub g: &'a [u8],
}

/// A DSA public key. RFC 3279 2.3.2. Display only: nothing here checks `p`, `q`, `g` or `y`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DsaPublicKey<'a> {
    /// The domain parameters when the algorithm identifier carries them (RFC 3279 2.3.2: they may be omitted, then
    /// the issuer's apply or they come by other means).
    pub parameters: Option<DsaParameters<'a>>,
    /// `y`, the `INTEGER` contents as encoded.
    pub y: &'a [u8],
}

/// An `id-RSASSA-PSS` key: optional parameters and the `RSAPublicKey`. RFC 4055 1.2 and 3.1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RsaPssPublicKey<'a> {
    /// The parameters that limit the key's use, `None` when absent (RFC 4055 3.1: either is allowed in a key).
    pub parameters: Option<PssParams<'a>>,
    /// The `RSAPublicKey`.
    pub key: RsaPublicKey<'a>,
}

impl<'a> SubjectPublicKeyInfo<'a> {
    fn offsets(&self) -> (usize, AlgorithmIdentifier<'a>) {
        (
            offset_in(self.encoding, self.algorithm.encoding),
            self.algorithm,
        )
    }

    /// The key type from the algorithm object identifier (`None` for an algorithm this module has no entry for).
    /// For `id-ecPublicKey` the curve is the `namedCurve` when the parameters are one.
    #[must_use]
    pub fn key_type(&self) -> Option<KeyType<'a>> {
        let oid = &self.algorithm.oid;
        let is = |arcs| oids::is(oid, arcs);
        Some(if is(oids::RSA_ENCRYPTION) {
            KeyType::Rsa
        } else if is(oids::ID_RSASSA_PSS)
            || is(ID_RSASSA_PSS_SHAKE128)
            || is(ID_RSASSA_PSS_SHAKE256)
        {
            KeyType::RsaPss
        } else if is(ID_DSA) {
            KeyType::Dsa
        } else if is(oids::ID_EC_PUBLIC_KEY) {
            let curve = match self.kind() {
                crate::spki::KeyKind::Ec { curve } => curve.map(Curve::from_oid),
                _ => None,
            };
            KeyType::Ec { curve }
        } else if is(oids::ID_ED25519) {
            KeyType::Ed25519
        } else if is(oids::ID_ED448) {
            KeyType::Ed448
        } else if is(oids::ID_X25519) {
            KeyType::X25519
        } else if is(oids::ID_X448) {
            KeyType::X448
        } else if is(ID_ML_DSA_44) {
            KeyType::MlDsa(MlDsaLevel::L44)
        } else if is(ID_ML_DSA_65) {
            KeyType::MlDsa(MlDsaLevel::L65)
        } else if is(ID_ML_DSA_87) {
            KeyType::MlDsa(MlDsaLevel::L87)
        } else {
            match PqAlgorithm::from_oid(oid)? {
                PqAlgorithm::MlDsa(l) => KeyType::MlDsa(l),
                PqAlgorithm::MlKem(l) => KeyType::MlKem(l),
                PqAlgorithm::SlhDsa(p) => KeyType::SlhDsa(p),
                PqAlgorithm::Hss => KeyType::Hss,
                PqAlgorithm::Xmss => KeyType::Xmss,
                PqAlgorithm::XmssMt => KeyType::XmssMt,
            }
        })
    }

    /// The raw key of an Ed25519, Ed448, X25519, X448 or ML-DSA key. RFC 8410 3 and 4: the parameters MUST be absent
    /// and the key is an exact multiple of 8 bits, here exactly the length of the algorithm; RFC 9881 2 and 4 say
    /// the same for ML-DSA.
    ///
    /// # Errors
    ///
    /// [`StructureKind::WrongKeyAlgorithm`], [`StructureKind::KeyParameters`] (any parameters),
    /// [`StructureKind::KeyBitString`] (unused bits or empty), [`StructureKind::KeyLength`].
    pub fn raw_public_key(&self) -> Result<RawKey<'a>, Error> {
        let (alg_at, alg) = self.offsets();
        let kind = match self.key_type() {
            Some(KeyType::Ed25519) => RawKeyKind::Ed25519,
            Some(KeyType::Ed448) => RawKeyKind::Ed448,
            Some(KeyType::X25519) => RawKeyKind::X25519,
            Some(KeyType::X448) => RawKeyKind::X448,
            Some(KeyType::MlDsa(l)) => RawKeyKind::MlDsa(l),
            _ => return Err(Error::structure(StructureKind::WrongKeyAlgorithm, alg_at)),
        };
        if alg.parameters.is_some() {
            return Err(Error::structure(
                StructureKind::KeyParameters,
                alg_at + parameters_error_offset(&alg),
            ));
        }
        let (key, base) = self.key_octets()?;
        if key.len() != kind.key_octets() {
            return Err(Error::structure(StructureKind::KeyLength, base));
        }
        Ok(RawKey { kind, key })
    }

    /// The domain parameters and `y` of an `id-dsa` key. RFC 3279 2.3.2: the parameters are omitted (the
    /// `AlgorithmIdentifier` is one component) or `Dss-Parms`; the key is a DER `INTEGER`. Every integer must be
    /// greater than zero (this crate's rule, as for RSA).
    ///
    /// # Errors
    ///
    /// [`StructureKind::WrongKeyAlgorithm`], [`StructureKind::KeyParameters`] (present but not three integers),
    /// [`StructureKind::KeyBitString`], [`StructureKind::NotPositive`] and the structure and DER errors of the walk.
    pub fn dsa_public_key(&self) -> Result<DsaPublicKey<'a>, Error> {
        let (alg_at, alg) = self.offsets();
        if !oids::is(&alg.oid, ID_DSA) {
            return Err(Error::structure(StructureKind::WrongKeyAlgorithm, alg_at));
        }
        let parameters = match alg.parameters {
            None => None,
            Some(p) => {
                let base = offset_in(self.encoding, p);
                let bad = || Error::structure(StructureKind::KeyParameters, base);
                let top = parse_exact(p, &LOOSE).map_err(|_| bad())?;
                if !is_sequence(&top) {
                    return Err(bad());
                }
                let mut it = kids(&top);
                let end = top.encoding().len();
                let mut next = || -> Result<&'a [u8], Error> {
                    let t = take(&mut it, end).map_err(|_| bad())?;
                    positive(&t).map_err(|e| shift(e, base))
                };
                let (p, q, g) = (next()?, next()?, next()?);
                finished(&mut it).map_err(|_| bad())?;
                Some(DsaParameters { p, q, g })
            }
        };
        let (data, base) = self.key_octets()?;
        let y = parse_exact(data, &LOOSE).map_err(|e| shift(e, base))?;
        Ok(DsaPublicKey {
            parameters,
            y: positive(&y).map_err(|e| shift(e, base))?,
        })
    }

    /// The parameters and `RSAPublicKey` of an `id-RSASSA-PSS` key. RFC 4055 1.2 and 3.1: the parameters are
    /// absent or `RSASSA-PSS-params`; the key bits are an `RSAPublicKey` exactly as for `rsaEncryption`.
    ///
    /// # Errors
    ///
    /// [`StructureKind::WrongKeyAlgorithm`], the errors of [`PssParams::decode`] and of
    /// [`rsa_public_key`](Self::rsa_public_key)'s key walk.
    pub fn rsa_pss_public_key(&self) -> Result<RsaPssPublicKey<'a>, Error> {
        let (alg_at, alg) = self.offsets();
        if !oids::is(&alg.oid, oids::ID_RSASSA_PSS) {
            return Err(Error::structure(StructureKind::WrongKeyAlgorithm, alg_at));
        }
        let parameters = match alg.parameters {
            None => None,
            Some(p) => {
                Some(PssParams::decode(p).map_err(|e| shift(e, offset_in(self.encoding, p)))?)
            }
        };
        Ok(RsaPssPublicKey {
            parameters,
            key: self.rsa_key_bits()?,
        })
    }
}

pub(crate) fn parameters_error_offset(alg: &AlgorithmIdentifier<'_>) -> usize {
    alg.parameters
        .map_or(alg.encoding.len(), |p| offset_in(alg.encoding, p))
}
