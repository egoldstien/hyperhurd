//! Post-quantum public keys and algorithm identifiers: ML-DSA (RFC 9881), ML-KEM (RFC 9935), SLH-DSA (RFC 9909) and
//! the stateful hash-based HSS/LMS, XMSS and XMSS^MT (RFC 9802, RFC 8554, RFC 8391, NIST SP 800-208).
//!
//! Structure only, like [`keys`](crate) and [`algorithms_more`](crate::algorithms_more): nothing here computes a
//! signature, decapsulates or checks that a key is a valid point of its lattice or tree. What is checked is what the
//! RFCs fix for the encoding: the object identifier, that the `AlgorithmIdentifier` parameters are absent, that the
//! `subjectPublicKey` is whole octets of the length of the parameter set (for HSS, XMSS and XMSS^MT, of the structure
//! the type codes in the key give), and which `keyUsage` bits a certificate holding such a key may assert.
//!
//! The typed view is [`SubjectPublicKeyInfo::pq_public_key`], which returns a [`PqPublicKey`] holding a
//! [`PqAlgorithm`] and the key octets. The profile lint ([`crate::profile`]) reports the same rules as findings.
//! Every identifier and size was read from the RFC text recorded in `docs/sources.md`.

use berkit::oid::ObjectIdentifier;

use crate::algorithms_more::{
    ID_ML_DSA_44, ID_ML_DSA_65, ID_ML_DSA_87, MlDsaLevel, parameters_error_offset,
};
use crate::error::{Error, StructureKind};
use crate::extvals::{KeyUsage, KeyUsageBit};
use crate::keys::offset_in;
use crate::oids::{self, Known};
use crate::spki::SubjectPublicKeyInfo;

/// The ML-KEM parameter set. RFC 9935 3 and Appendix B Table 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MlKemLevel {
    /// `id-alg-ml-kem-512`.
    L512,
    /// `id-alg-ml-kem-768`.
    L768,
    /// `id-alg-ml-kem-1024`.
    L1024,
}

impl MlKemLevel {
    /// The octet length of the public (encapsulation) key: 800, 1184 or 1568 (RFC 9935 4, Table 1).
    #[must_use]
    pub const fn public_key_octets(self) -> usize {
        match self {
            Self::L512 => 800,
            Self::L768 => 1184,
            Self::L1024 => 1568,
        }
    }

    /// The octet length of the expanded private (decapsulation) key: 1632, 2400 or 3168 (RFC 9935 6, Table 1).
    #[must_use]
    pub const fn expanded_private_key_octets(self) -> usize {
        match self {
            Self::L512 => 1632,
            Self::L768 => 2400,
            Self::L1024 => 3168,
        }
    }

    /// The octet length of the private-key seed: 64 for every level (RFC 9935 6, `d || z`).
    #[must_use]
    pub const fn seed_octets(self) -> usize {
        64
    }

    /// The octet length of a ciphertext: 768, 1088 or 1568 (RFC 9935 Table 1).
    #[must_use]
    pub const fn ciphertext_octets(self) -> usize {
        match self {
            Self::L512 => 768,
            Self::L768 => 1088,
            Self::L1024 => 1568,
        }
    }
}

impl MlDsaLevel {
    /// The octet length of a signature: 2420, 3309 or 4627 (RFC 9881 Appendix B, Table 2).
    #[must_use]
    pub const fn signature_octets(self) -> usize {
        match self {
            Self::L44 => 2420,
            Self::L65 => 3309,
            Self::L87 => 4627,
        }
    }

    /// The octet length of the private-key seed: 32 for every level (RFC 9881 6).
    #[must_use]
    pub const fn seed_octets(self) -> usize {
        32
    }

    /// The octet length of the expanded private key: 2560, 4032 or 4896 (RFC 9881 6, Table 2).
    #[must_use]
    pub const fn expanded_private_key_octets(self) -> usize {
        match self {
            Self::L44 => 2560,
            Self::L65 => 4032,
            Self::L87 => 4896,
        }
    }
}

/// The hash family of an SLH-DSA parameter set. RFC 9909 3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlhDsaFamily {
    /// `sha2`.
    Sha2,
    /// `shake`.
    Shake,
}

/// The security category of an SLH-DSA parameter set: 128, 192 or 256, the number in the identifier. It fixes `n`,
/// the hash length in octets: 16, 24 or 32. RFC 9909 5 paragraph 10.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlhDsaSecurity {
    /// 128 (`n` = 16 octets; NIST level 1).
    Bits128,
    /// 192 (`n` = 24 octets; NIST level 3).
    Bits192,
    /// 256 (`n` = 32 octets; NIST level 5).
    Bits256,
}

impl SlhDsaSecurity {
    /// `n`, the hash length in octets: 16, 24 or 32.
    #[must_use]
    pub const fn n(self) -> usize {
        match self {
            Self::Bits128 => 16,
            Self::Bits192 => 24,
            Self::Bits256 => 32,
        }
    }
}

/// The trade of an SLH-DSA parameter set: `s` is small signatures, `f` is fast signing. RFC 9909 Appendix B.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlhDsaSpeed {
    /// `s`.
    Small,
    /// `f`.
    Fast,
}

/// The pre-hash of a HashSLH-DSA identifier: the name after `-with-`. RFC 9909 3 and 4 paragraph 8.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlhDsaPreHash {
    /// `sha256`.
    Sha256,
    /// `sha512`.
    Sha512,
    /// `shake128` (output 256 bits).
    Shake128,
    /// `shake256` (output 512 bits).
    Shake256,
}

/// One SLH-DSA identifier: a parameter set, pure (`pre_hash` is `None`) or HashSLH-DSA. RFC 9909 3.
///
/// A pure key may not make a HashSLH-DSA signature and the reverse (RFC 9909 8 paragraph 1): the two are different
/// identifiers, different values of this type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlhDsaParams {
    /// `sha2` or `shake`.
    pub family: SlhDsaFamily,
    /// 128, 192 or 256.
    pub security: SlhDsaSecurity,
    /// `s` or `f`.
    pub speed: SlhDsaSpeed,
    /// `None` for Pure SLH-DSA, the pre-hash of a HashSLH-DSA identifier otherwise.
    pub pre_hash: Option<SlhDsaPreHash>,
}

impl SlhDsaParams {
    /// The octet length of the public key, `2 * n`: 32, 48 or 64 (RFC 9909 5 paragraph 10, Table 1).
    #[must_use]
    pub const fn public_key_octets(&self) -> usize {
        2 * self.security.n()
    }

    /// The octet length of the private key, `4 * n`: 64, 96 or 128 (RFC 9909 7 paragraph 4, Table 1).
    #[must_use]
    pub const fn private_key_octets(&self) -> usize {
        4 * self.security.n()
    }

    /// The octet length of a signature (RFC 9909 Appendix B, Table 1).
    #[must_use]
    pub const fn signature_octets(&self) -> usize {
        match (self.security, self.speed) {
            (SlhDsaSecurity::Bits128, SlhDsaSpeed::Small) => 7856,
            (SlhDsaSecurity::Bits128, SlhDsaSpeed::Fast) => 17088,
            (SlhDsaSecurity::Bits192, SlhDsaSpeed::Small) => 16224,
            (SlhDsaSecurity::Bits192, SlhDsaSpeed::Fast) => 35664,
            (SlhDsaSecurity::Bits256, SlhDsaSpeed::Small) => 29792,
            (SlhDsaSecurity::Bits256, SlhDsaSpeed::Fast) => 49856,
        }
    }
}

/// The post-quantum public key algorithms this module knows: the algorithm a key or a signature identifier names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PqAlgorithm {
    /// `id-ml-dsa-44`, `-65`, `-87` (RFC 9881).
    MlDsa(MlDsaLevel),
    /// `id-alg-ml-kem-512`, `-768`, `-1024` (RFC 9935). A key encapsulation key: never a signature algorithm.
    MlKem(MlKemLevel),
    /// `id-slh-dsa-*` and `id-hash-slh-dsa-*` (RFC 9909).
    SlhDsa(SlhDsaParams),
    /// `id-alg-hss-lms-hashsig` (RFC 9802 4.1, RFC 9708 4): a stateful hash-based signature.
    Hss,
    /// `id-alg-xmss-hashsig` (RFC 9802 4.2): a stateful hash-based signature.
    Xmss,
    /// `id-alg-xmssmt-hashsig` (RFC 9802 4.3): a stateful hash-based signature.
    XmssMt,
}

macro_rules! slh {
    ($family:ident, $security:ident, $speed:ident, $pre:expr) => {
        PqAlgorithm::SlhDsa(SlhDsaParams {
            family: SlhDsaFamily::$family,
            security: SlhDsaSecurity::$security,
            speed: SlhDsaSpeed::$speed,
            pre_hash: $pre,
        })
    };
}

macro_rules! table {
    ($($konst:ident, $name:literal, [$($arc:expr),*], $alg:expr;)*) => {
        $(
            #[doc = $name]
            pub const $konst: &[u64] = &[$($arc),*];
        )*
        /// The names of the identifiers of this module (the three ML-DSA ones are in
        /// [`algorithms_more::TABLE`](crate::algorithms_more::TABLE)), in the order of the specifications read.
        pub const TABLE: &[Known] = &[$(Known { name: $name, arcs: $konst }),*];
        const ALGORITHMS: &[(&[u64], &str, PqAlgorithm)] = &[$(($konst, $name, $alg)),*];
    };
}

table! {
    ID_ALG_ML_KEM_512, "id-alg-ml-kem-512", [2, 16, 840, 1, 101, 3, 4, 4, 1], PqAlgorithm::MlKem(MlKemLevel::L512);
    ID_ALG_ML_KEM_768, "id-alg-ml-kem-768", [2, 16, 840, 1, 101, 3, 4, 4, 2], PqAlgorithm::MlKem(MlKemLevel::L768);
    ID_ALG_ML_KEM_1024, "id-alg-ml-kem-1024", [2, 16, 840, 1, 101, 3, 4, 4, 3], PqAlgorithm::MlKem(MlKemLevel::L1024);
    ID_SLH_DSA_SHA2_128S, "id-slh-dsa-sha2-128s", [2, 16, 840, 1, 101, 3, 4, 3, 20], slh!(Sha2, Bits128, Small, None);
    ID_SLH_DSA_SHA2_128F, "id-slh-dsa-sha2-128f", [2, 16, 840, 1, 101, 3, 4, 3, 21], slh!(Sha2, Bits128, Fast, None);
    ID_SLH_DSA_SHA2_192S, "id-slh-dsa-sha2-192s", [2, 16, 840, 1, 101, 3, 4, 3, 22], slh!(Sha2, Bits192, Small, None);
    ID_SLH_DSA_SHA2_192F, "id-slh-dsa-sha2-192f", [2, 16, 840, 1, 101, 3, 4, 3, 23], slh!(Sha2, Bits192, Fast, None);
    ID_SLH_DSA_SHA2_256S, "id-slh-dsa-sha2-256s", [2, 16, 840, 1, 101, 3, 4, 3, 24], slh!(Sha2, Bits256, Small, None);
    ID_SLH_DSA_SHA2_256F, "id-slh-dsa-sha2-256f", [2, 16, 840, 1, 101, 3, 4, 3, 25], slh!(Sha2, Bits256, Fast, None);
    ID_SLH_DSA_SHAKE_128S, "id-slh-dsa-shake-128s", [2, 16, 840, 1, 101, 3, 4, 3, 26], slh!(Shake, Bits128, Small, None);
    ID_SLH_DSA_SHAKE_128F, "id-slh-dsa-shake-128f", [2, 16, 840, 1, 101, 3, 4, 3, 27], slh!(Shake, Bits128, Fast, None);
    ID_SLH_DSA_SHAKE_192S, "id-slh-dsa-shake-192s", [2, 16, 840, 1, 101, 3, 4, 3, 28], slh!(Shake, Bits192, Small, None);
    ID_SLH_DSA_SHAKE_192F, "id-slh-dsa-shake-192f", [2, 16, 840, 1, 101, 3, 4, 3, 29], slh!(Shake, Bits192, Fast, None);
    ID_SLH_DSA_SHAKE_256S, "id-slh-dsa-shake-256s", [2, 16, 840, 1, 101, 3, 4, 3, 30], slh!(Shake, Bits256, Small, None);
    ID_SLH_DSA_SHAKE_256F, "id-slh-dsa-shake-256f", [2, 16, 840, 1, 101, 3, 4, 3, 31], slh!(Shake, Bits256, Fast, None);
    ID_HASH_SLH_DSA_SHA2_128S_WITH_SHA256, "id-hash-slh-dsa-sha2-128s-with-sha256", [2, 16, 840, 1, 101, 3, 4, 3, 35], slh!(Sha2, Bits128, Small, Some(SlhDsaPreHash::Sha256));
    ID_HASH_SLH_DSA_SHA2_128F_WITH_SHA256, "id-hash-slh-dsa-sha2-128f-with-sha256", [2, 16, 840, 1, 101, 3, 4, 3, 36], slh!(Sha2, Bits128, Fast, Some(SlhDsaPreHash::Sha256));
    ID_HASH_SLH_DSA_SHA2_192S_WITH_SHA512, "id-hash-slh-dsa-sha2-192s-with-sha512", [2, 16, 840, 1, 101, 3, 4, 3, 37], slh!(Sha2, Bits192, Small, Some(SlhDsaPreHash::Sha512));
    ID_HASH_SLH_DSA_SHA2_192F_WITH_SHA512, "id-hash-slh-dsa-sha2-192f-with-sha512", [2, 16, 840, 1, 101, 3, 4, 3, 38], slh!(Sha2, Bits192, Fast, Some(SlhDsaPreHash::Sha512));
    ID_HASH_SLH_DSA_SHA2_256S_WITH_SHA512, "id-hash-slh-dsa-sha2-256s-with-sha512", [2, 16, 840, 1, 101, 3, 4, 3, 39], slh!(Sha2, Bits256, Small, Some(SlhDsaPreHash::Sha512));
    ID_HASH_SLH_DSA_SHA2_256F_WITH_SHA512, "id-hash-slh-dsa-sha2-256f-with-sha512", [2, 16, 840, 1, 101, 3, 4, 3, 40], slh!(Sha2, Bits256, Fast, Some(SlhDsaPreHash::Sha512));
    ID_HASH_SLH_DSA_SHAKE_128S_WITH_SHAKE128, "id-hash-slh-dsa-shake-128s-with-shake128", [2, 16, 840, 1, 101, 3, 4, 3, 41], slh!(Shake, Bits128, Small, Some(SlhDsaPreHash::Shake128));
    ID_HASH_SLH_DSA_SHAKE_128F_WITH_SHAKE128, "id-hash-slh-dsa-shake-128f-with-shake128", [2, 16, 840, 1, 101, 3, 4, 3, 42], slh!(Shake, Bits128, Fast, Some(SlhDsaPreHash::Shake128));
    ID_HASH_SLH_DSA_SHAKE_192S_WITH_SHAKE256, "id-hash-slh-dsa-shake-192s-with-shake256", [2, 16, 840, 1, 101, 3, 4, 3, 43], slh!(Shake, Bits192, Small, Some(SlhDsaPreHash::Shake256));
    ID_HASH_SLH_DSA_SHAKE_192F_WITH_SHAKE256, "id-hash-slh-dsa-shake-192f-with-shake256", [2, 16, 840, 1, 101, 3, 4, 3, 44], slh!(Shake, Bits192, Fast, Some(SlhDsaPreHash::Shake256));
    ID_HASH_SLH_DSA_SHAKE_256S_WITH_SHAKE256, "id-hash-slh-dsa-shake-256s-with-shake256", [2, 16, 840, 1, 101, 3, 4, 3, 45], slh!(Shake, Bits256, Small, Some(SlhDsaPreHash::Shake256));
    ID_HASH_SLH_DSA_SHAKE_256F_WITH_SHAKE256, "id-hash-slh-dsa-shake-256f-with-shake256", [2, 16, 840, 1, 101, 3, 4, 3, 46], slh!(Shake, Bits256, Fast, Some(SlhDsaPreHash::Shake256));
    ID_ALG_HSS_LMS_HASHSIG, "id-alg-hss-lms-hashsig", [1, 2, 840, 113_549, 1, 9, 16, 3, 17], PqAlgorithm::Hss;
    ID_ALG_XMSS_HASHSIG, "id-alg-xmss-hashsig", [1, 3, 6, 1, 5, 5, 7, 6, 34], PqAlgorithm::Xmss;
    ID_ALG_XMSSMT_HASHSIG, "id-alg-xmssmt-hashsig", [1, 3, 6, 1, 5, 5, 7, 6, 35], PqAlgorithm::XmssMt;
}

/// The key usage rule of a certificate that holds a key of an algorithm: what RFC 9881 5, RFC 9909 6, RFC 9935 5 and
/// RFC 9802 6 ask of the `keyUsage` extension when it is present.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyUsageVerdict {
    /// None of the bits the rule requires one of is set (for ML-KEM: `keyEncipherment` is not set).
    pub missing_required: bool,
    /// The first bit (in the order of [`KeyUsageBit`]) that the rule forbids and the extension sets.
    pub forbidden: Option<KeyUsageBit>,
}

impl KeyUsageVerdict {
    /// True when the extension satisfies the rule.
    #[must_use]
    pub const fn is_ok(&self) -> bool {
        !self.missing_required && self.forbidden.is_none()
    }
}

const ALL_BITS: [KeyUsageBit; 9] = [
    KeyUsageBit::DigitalSignature,
    KeyUsageBit::NonRepudiation,
    KeyUsageBit::KeyEncipherment,
    KeyUsageBit::DataEncipherment,
    KeyUsageBit::KeyAgreement,
    KeyUsageBit::KeyCertSign,
    KeyUsageBit::CrlSign,
    KeyUsageBit::EncipherOnly,
    KeyUsageBit::DecipherOnly,
];

impl PqAlgorithm {
    /// The algorithm an object identifier names, `None` for any other identifier.
    #[must_use]
    pub fn from_oid(oid: &ObjectIdentifier<'_>) -> Option<Self> {
        if oids::is(oid, ID_ML_DSA_44) {
            Some(Self::MlDsa(MlDsaLevel::L44))
        } else if oids::is(oid, ID_ML_DSA_65) {
            Some(Self::MlDsa(MlDsaLevel::L65))
        } else if oids::is(oid, ID_ML_DSA_87) {
            Some(Self::MlDsa(MlDsaLevel::L87))
        } else {
            ALGORITHMS
                .iter()
                .find(|(arcs, ..)| oids::is(oid, arcs))
                .map(|&(_, _, alg)| alg)
        }
    }

    /// The identifier's name as the specification writes it (`id-ml-dsa-65`, `id-alg-ml-kem-1024`, ...).
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::MlDsa(MlDsaLevel::L44) => "id-ml-dsa-44",
            Self::MlDsa(MlDsaLevel::L65) => "id-ml-dsa-65",
            Self::MlDsa(MlDsaLevel::L87) => "id-ml-dsa-87",
            other => ALGORITHMS
                .iter()
                .find(|&&(_, _, alg)| alg == other)
                .map_or("unknown", |&(_, name, _)| name),
        }
    }

    /// The arcs of the identifier.
    #[must_use]
    pub fn arcs(self) -> &'static [u64] {
        match self {
            Self::MlDsa(MlDsaLevel::L44) => ID_ML_DSA_44,
            Self::MlDsa(MlDsaLevel::L65) => ID_ML_DSA_65,
            Self::MlDsa(MlDsaLevel::L87) => ID_ML_DSA_87,
            other => ALGORITHMS
                .iter()
                .find(|&&(_, _, alg)| alg == other)
                .map_or(&[], |&(arcs, ..)| arcs),
        }
    }

    /// True for the signature algorithms: everything but ML-KEM, whose identifier names a key encapsulation key and
    /// is no signature algorithm (RFC 9935 3).
    #[must_use]
    pub const fn is_signature(self) -> bool {
        !matches!(self, Self::MlKem(_))
    }

    /// True for HSS/LMS, XMSS and XMSS^MT, whose private keys carry state (RFC 9802 3 and 10).
    #[must_use]
    pub const fn is_stateful(self) -> bool {
        matches!(self, Self::Hss | Self::Xmss | Self::XmssMt)
    }

    /// The octet length of the public key, `None` for HSS, XMSS and XMSS^MT, whose length follows from the
    /// parameter set inside the key.
    #[must_use]
    pub const fn public_key_octets(self) -> Option<usize> {
        match self {
            Self::MlDsa(l) => Some(l.public_key_octets()),
            Self::MlKem(l) => Some(l.public_key_octets()),
            Self::SlhDsa(p) => Some(p.public_key_octets()),
            Self::Hss | Self::Xmss | Self::XmssMt => None,
        }
    }

    /// The octet length of a signature made with the algorithm, `None` where it depends on the parameter set that
    /// is inside the key (HSS, XMSS, XMSS^MT) or where there is none (ML-KEM).
    #[must_use]
    pub const fn signature_octets(self) -> Option<usize> {
        match self {
            Self::MlDsa(l) => Some(l.signature_octets()),
            Self::SlhDsa(p) => Some(p.signature_octets()),
            Self::MlKem(_) | Self::Hss | Self::Xmss | Self::XmssMt => None,
        }
    }

    /// Check the key octets: the length of the parameter set, or for HSS, XMSS and XMSS^MT the structure the key
    /// carries. `Err(())` is an invalid key; nothing more is said.
    fn check_key(self, key: &[u8]) -> Result<(), StructureKind> {
        match self {
            Self::MlDsa(_) | Self::MlKem(_) | Self::SlhDsa(_) => {
                if Some(key.len()) == self.public_key_octets() {
                    Ok(())
                } else {
                    Err(StructureKind::KeyLength)
                }
            }
            Self::Hss => check_hss(key),
            Self::Xmss => check_xmss(key, xmss_n),
            Self::XmssMt => check_xmss(key, xmssmt_n),
        }
    }

    /// What the certificate's `keyUsage` extension must and must not assert when the subject key is of this
    /// algorithm. `ca` is whether `basicConstraints` asserts `cA`; only HSS, XMSS and XMSS^MT distinguish.
    ///
    /// ML-DSA (RFC 9881 5) and SLH-DSA (RFC 9909 6): at least one of `digitalSignature`, `nonRepudiation`,
    /// `keyCertSign`, `cRLSign`, and none of `keyEncipherment`, `dataEncipherment`, `keyAgreement`, `encipherOnly`,
    /// `decipherOnly`. ML-KEM (RFC 9935 5): `keyEncipherment` the only bit. HSS, XMSS, XMSS^MT (RFC 9802 6): in a CA
    /// certificate at least one of the four signature bits and no other bit; in an end entity certificate at least one
    /// of `digitalSignature`, `nonRepudiation`, `cRLSign` and no other bit (so no `keyCertSign`).
    #[must_use]
    pub fn key_usage_verdict(self, usage: &KeyUsage<'_>, ca: bool) -> KeyUsageVerdict {
        let allowed = |bit: KeyUsageBit| match self {
            Self::MlKem(_) => bit == KeyUsageBit::KeyEncipherment,
            Self::MlDsa(_) | Self::SlhDsa(_) => matches!(
                bit,
                KeyUsageBit::DigitalSignature
                    | KeyUsageBit::NonRepudiation
                    | KeyUsageBit::KeyCertSign
                    | KeyUsageBit::CrlSign
            ),
            Self::Hss | Self::Xmss | Self::XmssMt => {
                matches!(
                    bit,
                    KeyUsageBit::DigitalSignature
                        | KeyUsageBit::NonRepudiation
                        | KeyUsageBit::CrlSign
                ) || (ca && bit == KeyUsageBit::KeyCertSign)
            }
        };
        let missing_required = !ALL_BITS.iter().any(|&b| allowed(b) && usage.has(b));
        let forbidden = ALL_BITS
            .iter()
            .copied()
            .find(|&b| !allowed(b) && usage.has(b));
        KeyUsageVerdict {
            missing_required,
            forbidden,
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// HSS/LMS, XMSS and XMSS^MT public key structure.

fn be32(bytes: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(bytes.get(..4)?.try_into().ok()?))
}

/// `m`, the hash length in octets, of an LMS type code. RFC 8554 3.3 (5 to 9), RFC 9858 Table 2 (10 to 24).
const fn lms_m(code: u32) -> Option<usize> {
    match code {
        5..=9 | 0x0F..=0x13 => Some(32),
        0x0A..=0x0E | 0x14..=0x18 => Some(24),
        _ => None,
    }
}

/// Whether an LM-OTS type code is defined. RFC 8554 3.3 (1 to 4), RFC 9858 Table 1 (5 to 16).
const fn lmots_defined(code: u32) -> bool {
    matches!(code, 1..=0x10)
}

/// The `hss_public_key` of RFC 8554 3.3: `u32 L`, then an `lms_public_key`, `u32 type || u32 otstype || I[16] ||
/// K[m]`. `L` is 1 to 8 (`signed_keys<7>` bounds the levels above the first).
fn check_hss(key: &[u8]) -> Result<(), StructureKind> {
    let bad = StructureKind::HashBasedKey;
    let levels = be32(key).ok_or(bad)?;
    if !(1..=8).contains(&levels) {
        return Err(bad);
    }
    let lms_type = be32(&key[4..]).ok_or(bad)?;
    let ots_type = be32(&key[8..]).ok_or(bad)?;
    let m = lms_m(lms_type).ok_or(bad)?;
    if !lmots_defined(ots_type) || key.len() != 4 + 4 + 4 + 16 + m {
        return Err(bad);
    }
    Ok(())
}

/// `n` of an XMSS type code. RFC 8391 8 Table 7 (1 to 12) and NIST SP 800-208 B.2 (13 to 21).
const fn xmss_n(code: u32) -> Option<usize> {
    match code {
        1..=3 | 7..=9 | 0x10..=0x12 => Some(32),
        4..=6 | 0x0A..=0x0C => Some(64),
        0x0D..=0x0F | 0x13..=0x15 => Some(24),
        _ => None,
    }
}

/// `n` of an XMSS^MT type code. RFC 8391 8 Table 8 (1 to 32) and NIST SP 800-208 B.3 (33 to 56).
const fn xmssmt_n(code: u32) -> Option<usize> {
    match code {
        1..=8 | 0x11..=0x18 | 0x29..=0x30 => Some(32),
        9..=0x10 | 0x19..=0x20 => Some(64),
        0x21..=0x28 | 0x31..=0x38 => Some(24),
        _ => None,
    }
}

/// `xmss_public_key` of RFC 8391 4.1.7 (and 4.2.2 for XMSS^MT): a 4-octet algorithm type, `root` (n octets), `SEED`
/// (n octets).
fn check_xmss(key: &[u8], n_of: fn(u32) -> Option<usize>) -> Result<(), StructureKind> {
    let bad = StructureKind::HashBasedKey;
    let n = n_of(be32(key).ok_or(bad)?).ok_or(bad)?;
    if key.len() == 4 + 2 * n {
        Ok(())
    } else {
        Err(bad)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The typed key.

/// A post-quantum public key: the algorithm and the key octets (the contents of the `subjectPublicKey` bit string).
/// Not validated beyond what [`SubjectPublicKeyInfo::pq_public_key`] checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqPublicKey<'a> {
    /// The algorithm the identifier names.
    pub algorithm: PqAlgorithm,
    /// The key octets, a subslice of the encoding: the raw string of FIPS 203, 204, 205 or the HSS or XMSS key
    /// structure.
    pub bytes: &'a [u8],
}

impl<'a> SubjectPublicKeyInfo<'a> {
    /// The post-quantum key of this `SubjectPublicKeyInfo`: ML-DSA, ML-KEM, SLH-DSA (pure and HashSLH-DSA), HSS/LMS,
    /// XMSS or XMSS^MT. RFC 9881 2 and 4, RFC 9935 3 and 4, RFC 9909 3 and 5, RFC 9802 4 and 5.
    ///
    /// Strict: the `AlgorithmIdentifier` parameters are absent (every one of the RFCs says MUST); the key bits are
    /// whole octets; their length is the one of the parameter set (ML-DSA 1312, 1952, 2592; ML-KEM 800, 1184, 1568;
    /// SLH-DSA 2n of 32, 48, 64), or for HSS, XMSS and XMSS^MT the structure of the type codes inside the key (see
    /// `docs/notes/pq.md`). Nothing is checked about the key's mathematics.
    ///
    /// # Errors
    ///
    /// [`StructureKind::WrongKeyAlgorithm`] for another algorithm, [`StructureKind::KeyParameters`] for any
    /// parameters, [`StructureKind::KeyBitString`], [`StructureKind::KeyLength`] (ML-DSA, ML-KEM, SLH-DSA) and
    /// [`StructureKind::HashBasedKey`] (HSS, XMSS, XMSS^MT).
    pub fn pq_public_key(&self) -> Result<PqPublicKey<'a>, Error> {
        let alg = self.algorithm;
        let alg_at = offset_in(self.encoding, alg.encoding);
        let Some(algorithm) = PqAlgorithm::from_oid(&alg.oid) else {
            return Err(Error::structure(StructureKind::WrongKeyAlgorithm, alg_at));
        };
        if alg.parameters.is_some() {
            return Err(Error::structure(
                StructureKind::KeyParameters,
                alg_at + parameters_error_offset(&alg),
            ));
        }
        let (bytes, base) = self.key_octets()?;
        algorithm
            .check_key(bytes)
            .map_err(|kind| Error::structure(kind, base))?;
        Ok(PqPublicKey { algorithm, bytes })
    }
}
