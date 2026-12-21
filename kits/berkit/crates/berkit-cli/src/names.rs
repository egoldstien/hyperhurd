//! Names: universal types, the object identifiers the tool knows, and the clause behind each error class.

use berkit::ErrorClass;

/// The name of a UNIVERSAL tag number. X.680 §8.6 Table 1 and the type clauses of X.680.
pub fn universal_name(n: u64) -> Option<&'static str> {
    Some(match n {
        0 => "EOC",
        1 => "BOOLEAN",
        2 => "INTEGER",
        3 => "BIT STRING",
        4 => "OCTET STRING",
        5 => "NULL",
        6 => "OBJECT IDENTIFIER",
        7 => "ObjectDescriptor",
        8 => "EXTERNAL",
        9 => "REAL",
        10 => "ENUMERATED",
        11 => "EMBEDDED PDV",
        12 => "UTF8String",
        13 => "RELATIVE-OID",
        14 => "TIME",
        16 => "SEQUENCE",
        17 => "SET",
        18 => "NumericString",
        19 => "PrintableString",
        20 => "TeletexString",
        21 => "VideotexString",
        22 => "IA5String",
        23 => "UTCTime",
        24 => "GeneralizedTime",
        25 => "GraphicString",
        26 => "VisibleString",
        27 => "GeneralString",
        28 => "UniversalString",
        29 => "CHARACTER STRING",
        30 => "BMPString",
        31 => "DATE",
        32 => "TIME-OF-DAY",
        33 => "DATE-TIME",
        34 => "DURATION",
        35 => "OID-IRI",
        36 => "RELATIVE-OID-IRI",
        _ => return None,
    })
}

/// Object identifiers the tool names. Each row was read from the RFC that defines it (RFC 5280 Appendix A and
/// §4.2, RFC 8017 Appendix C and B.1, RFC 5480 §2.1, RFC 5758 §2 and §3.2, RFC 8410 §3); berkit itself has no
/// name table.
pub const OIDS: &[(&str, &str)] = &[
    ("1.2.840.113549.1.1.1", "rsaEncryption"),
    ("1.2.840.113549.1.1.5", "sha1WithRSAEncryption"),
    ("1.2.840.113549.1.1.8", "id-mgf1"),
    ("1.2.840.113549.1.1.10", "id-RSASSA-PSS"),
    ("1.2.840.113549.1.1.11", "sha256WithRSAEncryption"),
    ("1.2.840.113549.1.1.12", "sha384WithRSAEncryption"),
    ("1.2.840.113549.1.1.13", "sha512WithRSAEncryption"),
    ("1.2.840.113549.1.9.1", "emailAddress"),
    ("1.2.840.10045.2.1", "id-ecPublicKey"),
    ("1.2.840.10045.3.1.7", "secp256r1"),
    ("1.3.132.0.34", "secp384r1"),
    ("1.3.132.0.35", "secp521r1"),
    ("1.2.840.10045.4.3.2", "ecdsa-with-SHA256"),
    ("1.2.840.10045.4.3.3", "ecdsa-with-SHA384"),
    ("1.2.840.10045.4.3.4", "ecdsa-with-SHA512"),
    ("1.3.101.110", "id-X25519"),
    ("1.3.101.111", "id-X448"),
    ("1.3.101.112", "id-Ed25519"),
    ("1.3.101.113", "id-Ed448"),
    ("1.3.14.3.2.26", "id-sha1"),
    ("2.16.840.1.101.3.4.2.1", "id-sha256"),
    ("2.16.840.1.101.3.4.2.2", "id-sha384"),
    ("2.16.840.1.101.3.4.2.3", "id-sha512"),
    ("2.5.4.3", "id-at-commonName"),
    ("2.5.4.5", "id-at-serialNumber"),
    ("2.5.4.6", "id-at-countryName"),
    ("2.5.4.7", "id-at-localityName"),
    ("2.5.4.8", "id-at-stateOrProvinceName"),
    ("2.5.4.10", "id-at-organizationName"),
    ("2.5.4.11", "id-at-organizationalUnitName"),
    ("2.5.29.14", "id-ce-subjectKeyIdentifier"),
    ("2.5.29.15", "id-ce-keyUsage"),
    ("2.5.29.17", "id-ce-subjectAltName"),
    ("2.5.29.19", "id-ce-basicConstraints"),
    ("2.5.29.31", "id-ce-cRLDistributionPoints"),
    ("2.5.29.32", "id-ce-certificatePolicies"),
    ("2.5.29.35", "id-ce-authorityKeyIdentifier"),
    ("2.5.29.37", "id-ce-extKeyUsage"),
    ("1.3.6.1.5.5.7.1.1", "id-pe-authorityInfoAccess"),
    ("1.3.6.1.5.5.7.3.1", "id-kp-serverAuth"),
    ("1.3.6.1.5.5.7.3.2", "id-kp-clientAuth"),
    ("1.3.6.1.5.5.7.48.1", "id-ad-ocsp"),
    ("1.3.6.1.5.5.7.48.2", "id-ad-caIssuers"),
];

/// The name of a dotted-decimal OID, if the table has it.
pub fn oid_name(dotted: &str) -> Option<&'static str> {
    OIDS.iter().find(|(d, _)| *d == dotted).map(|(_, n)| *n)
}

/// The dotted-decimal OID of a name (ASCII case ignored), if the table has it.
pub fn oid_by_name(name: &str) -> Option<&'static str> {
    OIDS.iter()
        .find(|(_, n)| n.eq_ignore_ascii_case(name))
        .map(|(d, _)| *d)
}

/// The clause behind an error class, from the doc comments of `berkit::ErrorClass`. Classes marked "policy"
/// have no clause: the standard sets no rule there.
pub const fn clause(class: ErrorClass) -> &'static str {
    match class {
        ErrorClass::Truncated => "X.690 §8.1.1.1, §8.1.3.3",
        ErrorClass::ReservedLength => "X.690 §8.1.3.5 c)",
        ErrorClass::IndefiniteOnPrimitive => "X.690 §8.1.3.2 a), §8.1.3.6",
        ErrorClass::LengthOverrun => "X.690 §8.1.3.3, §8.1.4",
        ErrorClass::MissingEoc => "X.690 §8.1.3.6.2, §8.1.5",
        ErrorClass::NonMinimalTag => "X.690 §8.1.2.2, §8.1.2.4.2 c)",
        ErrorClass::LimitExceeded => "policy limit, no clause",
        ErrorClass::WrongForm => {
            "X.690 §8.1.2.5 and the type's clause (§8.2.1, §8.3.1, §8.8.1, §8.9.1)"
        }
        ErrorClass::BadContents => "X.690 contents rule of the type (§8.2.1, §8.8.2, §8.6.2.2)",
        ErrorClass::NonMinimalInteger => "X.690 §8.3.2",
        ErrorClass::NonMinimalSubidentifier => "X.690 §8.19.2, §8.20.2",
        ErrorClass::TrailingData => "policy, derived from X.690 §8.1.1.1",
        ErrorClass::StrayEoc => "X.690 §8.1.5, X.680 §8.6 Table 1",
        ErrorClass::NonMinimalLength | ErrorClass::IndefiniteLength => "X.690 §10.1",
        ErrorClass::ConstructedString => "X.690 §10.2",
        ErrorClass::BooleanNotFf => "X.690 §11.1",
        ErrorClass::UnusedBitsNonzero => "X.690 §11.2.1",
        ErrorClass::BitstringTrailingZeros => "X.690 §11.2.2",
        ErrorClass::SetOrder => "X.690 §10.3",
        ErrorClass::SetofOrder => "X.690 §11.6",
        ErrorClass::DefaultEncoded => "X.690 §11.5",
        ErrorClass::TimeFormat => "X.690 §11.7, §11.8",
        ErrorClass::RealForm => "X.690 §11.3",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_class_has_a_clause_and_the_oid_table_is_sane() {
        for c in ErrorClass::ALL {
            assert_ne!(clause(c), "");
        }
        for (i, (d, n)) in OIDS.iter().enumerate() {
            assert!(d.split('.').all(|a| a.parse::<u64>().is_ok()), "{d}");
            assert!(OIDS[..i].iter().all(|(d2, n2)| d2 != d && n2 != n), "{d}");
        }
        assert_eq!(oid_by_name("RSAENCRYPTION"), Some("1.2.840.113549.1.1.1"));
        assert_eq!(oid_name("2.5.4.3"), Some("id-at-commonName"));
    }
}
