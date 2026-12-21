//! A table of well-known object identifiers, as arcs, with the names their specifications give them.
//!
//! Every entry was read from the RFC text named in `docs/sources.md` (RFC 5280 A.1 and A.2, RFC 4514 section 3,
//! RFC 3279, RFC 5480, RFC 5758, RFC 8017 appendix C, RFC 8410 section 3), never typed from memory. The table is
//! arcs, not octets: [`is`] and [`name`] compare the arcs berkit decodes, and `tests/oids.rs` encodes every entry
//! with berkit's encoder and decodes it back. A name is for display; it decides nothing.

use berkit::oid::ObjectIdentifier;

/// One table entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Known {
    /// The identifier the specification gives the value (`rsaEncryption`, `id-ce-keyUsage`).
    pub name: &'static str,
    /// The arcs.
    pub arcs: &'static [u64],
}

macro_rules! table {
    ($($konst:ident, $name:literal, [$($arc:expr),*];)*) => {
        $(
            #[doc = $name]
            pub const $konst: &[u64] = &[$($arc),*];
        )*
        /// Every entry, in the order of the specifications read.
        pub const TABLE: &[Known] = &[$(Known { name: $name, arcs: $konst }),*];
    };
}

table! {
    AUTHORITY_KEY_IDENTIFIER, "id-ce-authorityKeyIdentifier", [2, 5, 29, 35];
    SUBJECT_KEY_IDENTIFIER, "id-ce-subjectKeyIdentifier", [2, 5, 29, 14];
    KEY_USAGE, "id-ce-keyUsage", [2, 5, 29, 15];
    PRIVATE_KEY_USAGE_PERIOD, "id-ce-privateKeyUsagePeriod", [2, 5, 29, 16];
    CERTIFICATE_POLICIES, "id-ce-certificatePolicies", [2, 5, 29, 32];
    POLICY_MAPPINGS, "id-ce-policyMappings", [2, 5, 29, 33];
    SUBJECT_ALT_NAME, "id-ce-subjectAltName", [2, 5, 29, 17];
    ISSUER_ALT_NAME, "id-ce-issuerAltName", [2, 5, 29, 18];
    SUBJECT_DIRECTORY_ATTRIBUTES, "id-ce-subjectDirectoryAttributes", [2, 5, 29, 9];
    BASIC_CONSTRAINTS, "id-ce-basicConstraints", [2, 5, 29, 19];
    NAME_CONSTRAINTS, "id-ce-nameConstraints", [2, 5, 29, 30];
    POLICY_CONSTRAINTS, "id-ce-policyConstraints", [2, 5, 29, 36];
    CRL_DISTRIBUTION_POINTS, "id-ce-cRLDistributionPoints", [2, 5, 29, 31];
    EXT_KEY_USAGE, "id-ce-extKeyUsage", [2, 5, 29, 37];
    INHIBIT_ANY_POLICY, "id-ce-inhibitAnyPolicy", [2, 5, 29, 54];
    FRESHEST_CRL, "id-ce-freshestCRL", [2, 5, 29, 46];
    CRL_NUMBER, "id-ce-cRLNumber", [2, 5, 29, 20];
    ISSUING_DISTRIBUTION_POINT, "id-ce-issuingDistributionPoint", [2, 5, 29, 28];
    DELTA_CRL_INDICATOR, "id-ce-deltaCRLIndicator", [2, 5, 29, 27];
    CRL_REASONS, "id-ce-cRLReasons", [2, 5, 29, 21];
    CERTIFICATE_ISSUER, "id-ce-certificateIssuer", [2, 5, 29, 29];
    HOLD_INSTRUCTION_CODE, "id-ce-holdInstructionCode", [2, 5, 29, 23];
    INVALIDITY_DATE, "id-ce-invalidityDate", [2, 5, 29, 24];
    ANY_POLICY, "anyPolicy", [2, 5, 29, 32, 0];
    ANY_EXTENDED_KEY_USAGE, "anyExtendedKeyUsage", [2, 5, 29, 37, 0];
    NO_REV_AVAIL, "id-ce-noRevAvail", [2, 5, 29, 56];
    ID_ON_SMTP_UTF8_MAILBOX, "id-on-SmtpUTF8Mailbox", [1, 3, 6, 1, 5, 5, 7, 8, 9];
    ID_ALG_UNSIGNED, "id-alg-unsigned", [1, 3, 6, 1, 5, 5, 7, 6, 36];
    ID_RDNA_UNSIGNED, "id-rdna-unsigned", [1, 3, 6, 1, 5, 5, 7, 25, 1];
    AUTHORITY_INFO_ACCESS, "id-pe-authorityInfoAccess", [1, 3, 6, 1, 5, 5, 7, 1, 1];
    SUBJECT_INFO_ACCESS, "id-pe-subjectInfoAccess", [1, 3, 6, 1, 5, 5, 7, 1, 11];
    QT_CPS, "id-qt-cps", [1, 3, 6, 1, 5, 5, 7, 2, 1];
    QT_UNOTICE, "id-qt-unotice", [1, 3, 6, 1, 5, 5, 7, 2, 2];
    KP_SERVER_AUTH, "id-kp-serverAuth", [1, 3, 6, 1, 5, 5, 7, 3, 1];
    KP_CLIENT_AUTH, "id-kp-clientAuth", [1, 3, 6, 1, 5, 5, 7, 3, 2];
    KP_CODE_SIGNING, "id-kp-codeSigning", [1, 3, 6, 1, 5, 5, 7, 3, 3];
    KP_EMAIL_PROTECTION, "id-kp-emailProtection", [1, 3, 6, 1, 5, 5, 7, 3, 4];
    KP_TIME_STAMPING, "id-kp-timeStamping", [1, 3, 6, 1, 5, 5, 7, 3, 8];
    KP_OCSP_SIGNING, "id-kp-OCSPSigning", [1, 3, 6, 1, 5, 5, 7, 3, 9];
    AD_OCSP, "id-ad-ocsp", [1, 3, 6, 1, 5, 5, 7, 48, 1];
    AD_CA_ISSUERS, "id-ad-caIssuers", [1, 3, 6, 1, 5, 5, 7, 48, 2];
    AD_TIME_STAMPING, "id-ad-timeStamping", [1, 3, 6, 1, 5, 5, 7, 48, 3];
    AD_CA_REPOSITORY, "id-ad-caRepository", [1, 3, 6, 1, 5, 5, 7, 48, 5];
    AT_NAME, "id-at-name", [2, 5, 4, 41];
    AT_SURNAME, "id-at-surname", [2, 5, 4, 4];
    AT_GIVEN_NAME, "id-at-givenName", [2, 5, 4, 42];
    AT_INITIALS, "id-at-initials", [2, 5, 4, 43];
    AT_GENERATION_QUALIFIER, "id-at-generationQualifier", [2, 5, 4, 44];
    AT_COMMON_NAME, "id-at-commonName", [2, 5, 4, 3];
    AT_LOCALITY_NAME, "id-at-localityName", [2, 5, 4, 7];
    AT_STATE_OR_PROVINCE_NAME, "id-at-stateOrProvinceName", [2, 5, 4, 8];
    AT_ORGANIZATION_NAME, "id-at-organizationName", [2, 5, 4, 10];
    AT_ORGANIZATIONAL_UNIT_NAME, "id-at-organizationalUnitName", [2, 5, 4, 11];
    AT_TITLE, "id-at-title", [2, 5, 4, 12];
    AT_DN_QUALIFIER, "id-at-dnQualifier", [2, 5, 4, 46];
    AT_COUNTRY_NAME, "id-at-countryName", [2, 5, 4, 6];
    AT_SERIAL_NUMBER, "id-at-serialNumber", [2, 5, 4, 5];
    AT_PSEUDONYM, "id-at-pseudonym", [2, 5, 4, 65];
    AT_STREET_ADDRESS, "streetAddress", [2, 5, 4, 9];
    DOMAIN_COMPONENT, "id-domainComponent", [0, 9, 2342, 19_200_300, 100, 1, 25];
    USER_ID, "userId", [0, 9, 2342, 19_200_300, 100, 1, 1];
    EMAIL_ADDRESS, "id-emailAddress", [1, 2, 840, 113_549, 1, 9, 1];
    RSA_ENCRYPTION, "rsaEncryption", [1, 2, 840, 113_549, 1, 1, 1];
    MD2_WITH_RSA_ENCRYPTION, "md2WithRSAEncryption", [1, 2, 840, 113_549, 1, 1, 2];
    MD5_WITH_RSA_ENCRYPTION, "md5WithRSAEncryption", [1, 2, 840, 113_549, 1, 1, 4];
    SHA1_WITH_RSA_ENCRYPTION, "sha1WithRSAEncryption", [1, 2, 840, 113_549, 1, 1, 5];
    SHA224_WITH_RSA_ENCRYPTION, "sha224WithRSAEncryption", [1, 2, 840, 113_549, 1, 1, 14];
    SHA256_WITH_RSA_ENCRYPTION, "sha256WithRSAEncryption", [1, 2, 840, 113_549, 1, 1, 11];
    SHA384_WITH_RSA_ENCRYPTION, "sha384WithRSAEncryption", [1, 2, 840, 113_549, 1, 1, 12];
    SHA512_WITH_RSA_ENCRYPTION, "sha512WithRSAEncryption", [1, 2, 840, 113_549, 1, 1, 13];
    SHA512_224_WITH_RSA_ENCRYPTION, "sha512-224WithRSAEncryption", [1, 2, 840, 113_549, 1, 1, 15];
    SHA512_256_WITH_RSA_ENCRYPTION, "sha512-256WithRSAEncryption", [1, 2, 840, 113_549, 1, 1, 16];
    ID_MGF1, "id-mgf1", [1, 2, 840, 113_549, 1, 1, 8];
    ID_RSASSA_PSS, "id-RSASSA-PSS", [1, 2, 840, 113_549, 1, 1, 10];
    ID_EC_PUBLIC_KEY, "id-ecPublicKey", [1, 2, 840, 10045, 2, 1];
    SECP256R1, "secp256r1", [1, 2, 840, 10045, 3, 1, 7];
    SECP384R1, "secp384r1", [1, 3, 132, 0, 34];
    SECP521R1, "secp521r1", [1, 3, 132, 0, 35];
    ECDSA_WITH_SHA224, "ecdsa-with-SHA224", [1, 2, 840, 10045, 4, 3, 1];
    ECDSA_WITH_SHA256, "ecdsa-with-SHA256", [1, 2, 840, 10045, 4, 3, 2];
    ECDSA_WITH_SHA384, "ecdsa-with-SHA384", [1, 2, 840, 10045, 4, 3, 3];
    ECDSA_WITH_SHA512, "ecdsa-with-SHA512", [1, 2, 840, 10045, 4, 3, 4];
    ID_X25519, "id-X25519", [1, 3, 101, 110];
    ID_X448, "id-X448", [1, 3, 101, 111];
    ID_ED25519, "id-Ed25519", [1, 3, 101, 112];
    ID_ED448, "id-Ed448", [1, 3, 101, 113];
}

/// True when `oid` has exactly these arcs.
#[must_use]
pub fn is(oid: &ObjectIdentifier<'_>, arcs: &[u64]) -> bool {
    let mut it = oid.arcs();
    for &want in arcs {
        match it.next() {
            Some(arc) if arc.to_u64() == Some(want) => {}
            _ => return false,
        }
    }
    it.next().is_none()
}

/// The table entry for `oid`, if it has one.
#[must_use]
pub fn lookup(oid: &ObjectIdentifier<'_>) -> Option<&'static Known> {
    TABLE.iter().find(|k| is(oid, k.arcs))
}

/// The registered name of `oid`, if it is in the table.
#[must_use]
pub fn name(oid: &ObjectIdentifier<'_>) -> Option<&'static str> {
    lookup(oid).map(|k| k.name)
}
