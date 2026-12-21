//! An opt-in lint of one certificate against the CNSA 2.0 certificate profile: [`lint_cnsa2`].
//!
//! The profile is the Internet-Draft `draft-jenkins-cnsa2-pkix-profile-08` (2026-12-02, Independent Submission,
//! Informational): **work in progress, not an RFC**, no IETF consensus. Every finding cites the section of the draft
//! it comes from (read 2026-12-06; `docs/sources.md`). It is separate from [`crate::profile`] because a certificate
//! that is not a CNSA 2.0 certificate is not thereby wrong: this lint is only for a caller who asks for the profile.
//! The lint is structure only; it does not verify a signature and decides no trust.
//!
//! "Self-signed" is approximated as in [`crate::profile`]: identical issuer and subject encodings.

use crate::algorithms_more::{ID_ML_DSA_87, MlDsaLevel};
use crate::cert::Certificate;
use crate::ext::Decoded;
use crate::extvals::KeyUsageBit;
use crate::oids;
use crate::policy::Policy;
use crate::pq::{MlKemLevel, PqAlgorithm};

macro_rules! findings {
    ($($var:ident, $id:literal, $must:literal, $anchor:literal, $desc:literal;)*) => {
        /// One way a certificate departs from the CNSA 2.0 certificate profile (a draft, not an RFC).
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum Cnsa2Finding { $(#[doc = $desc] $var,)* }
        impl Cnsa2Finding {
            /// Every finding, in declaration order.
            pub const ALL: &'static [Self] = &[$(Self::$var),*];
            /// A short stable identifier.
            #[must_use] pub const fn id(self) -> &'static str { match self { $(Self::$var => $id,)* } }
            /// True for MUST, false for SHOULD.
            #[must_use] pub const fn is_must(self) -> bool { match self { $(Self::$var => $must,)* } }
            /// The section of the draft: `draft-jenkins-cnsa2-pkix-profile-08` and a section number.
            #[must_use] pub const fn anchor(self) -> &'static str { match self { $(Self::$var => concat!("draft-jenkins-cnsa2-pkix-profile-08 ", $anchor),)* } }
            /// One sentence, for people.
            #[must_use] pub const fn description(self) -> &'static str { match self { $(Self::$var => $desc,)* } }
        }
    };
}

findings! {
    NotVersion3, "cnsa2-not-v3", true, "4 and 6.3", "The certificate is not X.509 v3.";
    SubjectKeyNotCnsa2, "cnsa2-subject-key", true, "4 and 6.4", "The subject public key is not a well formed ML-DSA-87 or ML-KEM-1024 key with the parameters absent.";
    SignatureNotMlDsa87, "cnsa2-signature-algorithm", true, "4 and 6.1", "The signature or signatureAlgorithm is not id-ml-dsa-87 with the parameters absent.";
    SignatureLength, "cnsa2-signature-length", true, "6.2", "The signatureValue is not the 4627 octets of an ML-DSA-87 signature.";
    CaWithoutSubjectKeyIdentifier, "cnsa2-ca-without-ski", true, "7.1 and 7.2", "A CA certificate has no subjectKeyIdentifier.";
    CaWithoutKeyUsage, "cnsa2-ca-without-key-usage", true, "7.1 and 7.2", "A CA certificate has no keyUsage extension.";
    CaWithoutBasicConstraints, "cnsa2-ca-without-basic-constraints", true, "7.1 and 7.2", "A CA certificate has no basicConstraints with cA asserted, or it is not critical.";
    CaKeyUsageBits, "cnsa2-ca-key-usage-bits", true, "7.1 and 7.2", "A CA keyUsage is not critical, lacks keyCertSign or cRLSign, or asserts a bit besides digitalSignature and nonRepudiation.";
    SelfSignedCaPathLen, "cnsa2-self-signed-ca-path-len", true, "7.1", "A self-signed CA certificate has a pathLenConstraint.";
    NonSelfSignedCaWithoutAki, "cnsa2-ca-without-aki", true, "7.2", "A non-self-signed CA certificate has no authorityKeyIdentifier.";
    EndEntityWithoutKeyUsage, "cnsa2-ee-without-key-usage", true, "7.3", "An end entity certificate has no keyUsage extension.";
    EndEntityKeyUsageBits, "cnsa2-ee-key-usage-bits", true, "7.3", "An end entity keyUsage is not critical, or is not digitalSignature (nonRepudiation optional) for a signature key and keyEncipherment alone for an ML-KEM-1024 key.";
    EndEntityWithoutExtendedKeyUsage, "cnsa2-ee-without-eku", true, "7.3", "An end entity certificate has no extendedKeyUsage extension.";
    AnyExtendedKeyUsage, "cnsa2-any-extended-key-usage", true, "7.3", "extendedKeyUsage asserts anyExtendedKeyUsage.";
    CertificatePoliciesCritical, "cnsa2-certificate-policies-critical", true, "7.2 and 7.3", "certificatePolicies is critical.";
    EndEntityWithoutSubjectKeyIdentifier, "cnsa2-ee-without-ski", false, "7.3", "An end entity certificate has no subjectKeyIdentifier.";
}

/// The findings of one certificate.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Cnsa2Findings(u32);

impl Cnsa2Findings {
    /// True when nothing was found.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0 == 0
    }

    /// True when `f` is in the set.
    #[must_use]
    pub const fn contains(&self, f: Cnsa2Finding) -> bool {
        self.0 & (1 << f as u32) != 0
    }

    /// The findings in declaration order.
    pub fn iter(&self) -> impl Iterator<Item = Cnsa2Finding> + '_ {
        Cnsa2Finding::ALL
            .iter()
            .copied()
            .filter(|&f| self.contains(f))
    }

    /// True when a finding that is a MUST is present.
    #[must_use]
    pub fn has_must(&self) -> bool {
        self.iter().any(Cnsa2Finding::is_must)
    }

    const fn insert(&mut self, f: Cnsa2Finding) {
        self.0 |= 1 << f as u32;
    }
}

const _: () = assert!(Cnsa2Finding::ALL.len() <= 32);

/// Lint `cert` against the CNSA 2.0 certificate profile, decoding extensions under [`Policy::STRICT`].
/// Structure only; see the module documentation for what the profile is (a draft).
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn lint_cnsa2(cert: &Certificate<'_>) -> Cnsa2Findings {
    use Cnsa2Finding as F;
    let policy = Policy::STRICT;
    let mut out = Cnsa2Findings::default();
    if cert.tbs.version.number() != Some(3) {
        out.insert(F::NotVersion3);
    }
    let key = cert.tbs.spki.pq_public_key().ok();
    let kem = matches!(key.map(|k| k.algorithm), Some(PqAlgorithm::MlKem(_)));
    let kem1024 = matches!(
        key.map(|k| k.algorithm),
        Some(PqAlgorithm::MlKem(MlKemLevel::L1024))
    );
    let sig_key = matches!(
        key.map(|k| k.algorithm),
        Some(PqAlgorithm::MlDsa(MlDsaLevel::L87))
    );
    if !kem1024 && !sig_key {
        out.insert(F::SubjectKeyNotCnsa2);
    }
    let ml87 = |a: &crate::AlgorithmIdentifier<'_>| {
        oids::is(&a.oid, ID_ML_DSA_87) && a.parameters.is_none()
    };
    if !ml87(&cert.tbs.signature) || !ml87(&cert.signature_algorithm) {
        out.insert(F::SignatureNotMlDsa87);
    }
    let s = cert.signature_value;
    if s.unused_bits() != 0 || s.data().len() != MlDsaLevel::L87.signature_octets() {
        out.insert(F::SignatureLength);
    }

    let ext = &cert.tbs.extensions;
    let get = |arcs| {
        let e = ext.find(arcs)?;
        Some((e.decode(&policy).ok()?, e.critical))
    };
    let bc = match get(oids::BASIC_CONSTRAINTS) {
        Some((Decoded::BasicConstraints(b), c)) => Some((b, c)),
        _ => None,
    };
    let ku = match get(oids::KEY_USAGE) {
        Some((Decoded::KeyUsage(k), c)) => Some((k, c)),
        _ => None,
    };
    let ca = bc.is_some_and(|(b, _)| b.ca);
    let self_signed = cert.tbs.issuer.content() == cert.tbs.subject.content();
    let ski = ext.find(oids::SUBJECT_KEY_IDENTIFIER).is_some();
    if ext
        .find(oids::CERTIFICATE_POLICIES)
        .is_some_and(|e| e.critical)
    {
        out.insert(F::CertificatePoliciesCritical);
    }
    let has = |k: &crate::extvals::KeyUsage<'_>, b| k.has(b);
    if ca {
        if !ski {
            out.insert(F::CaWithoutSubjectKeyIdentifier);
        }
        if bc.is_some_and(|(_, c)| !c) {
            out.insert(F::CaWithoutBasicConstraints);
        }
        match ku {
            None => out.insert(F::CaWithoutKeyUsage),
            Some((k, critical)) => {
                let extra = [
                    KeyUsageBit::KeyEncipherment,
                    KeyUsageBit::DataEncipherment,
                    KeyUsageBit::KeyAgreement,
                    KeyUsageBit::EncipherOnly,
                    KeyUsageBit::DecipherOnly,
                ]
                .into_iter()
                .any(|b| has(&k, b));
                if !critical
                    || !has(&k, KeyUsageBit::KeyCertSign)
                    || !has(&k, KeyUsageBit::CrlSign)
                    || extra
                {
                    out.insert(F::CaKeyUsageBits);
                }
            }
        }
        if self_signed {
            if bc.is_some_and(|(b, _)| b.path_len_constraint.is_some()) {
                out.insert(F::SelfSignedCaPathLen);
            }
        } else if ext.find(oids::AUTHORITY_KEY_IDENTIFIER).is_none() {
            out.insert(F::NonSelfSignedCaWithoutAki);
        }
    } else {
        // An absent or undecodable basicConstraints is an end entity certificate.
        if !ski {
            out.insert(F::EndEntityWithoutSubjectKeyIdentifier);
        }
        match ku {
            None => out.insert(F::EndEntityWithoutKeyUsage),
            Some((k, critical)) => {
                let only = |allowed: &[KeyUsageBit]| {
                    allowed.iter().any(|&b| has(&k, b))
                        && [
                            KeyUsageBit::DigitalSignature,
                            KeyUsageBit::NonRepudiation,
                            KeyUsageBit::KeyEncipherment,
                            KeyUsageBit::DataEncipherment,
                            KeyUsageBit::KeyAgreement,
                            KeyUsageBit::KeyCertSign,
                            KeyUsageBit::CrlSign,
                            KeyUsageBit::EncipherOnly,
                            KeyUsageBit::DecipherOnly,
                        ]
                        .into_iter()
                        .all(|b| !has(&k, b) || allowed.contains(&b))
                };
                let ok = if kem {
                    only(&[KeyUsageBit::KeyEncipherment])
                } else {
                    has(&k, KeyUsageBit::DigitalSignature)
                        && only(&[KeyUsageBit::DigitalSignature, KeyUsageBit::NonRepudiation])
                };
                if !critical || !ok {
                    out.insert(F::EndEntityKeyUsageBits);
                }
            }
        }
        match get(oids::EXT_KEY_USAGE) {
            Some((Decoded::ExtendedKeyUsage(eku), _)) => {
                if eku
                    .iter()
                    .any(|p| oids::is(&p, oids::ANY_EXTENDED_KEY_USAGE))
                {
                    out.insert(F::AnyExtendedKeyUsage);
                }
            }
            _ => out.insert(F::EndEntityWithoutExtendedKeyUsage),
        }
    }
    out
}
