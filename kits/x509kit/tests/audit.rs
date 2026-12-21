//! Mutation audit tests (see `docs/notes/audit.md`): each test here kills a mutant that survived the earlier suites.
#![allow(
    clippy::cast_possible_truncation,
    clippy::doc_markdown,
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::many_single_char_names,
    clippy::unreadable_literal
)]

mod common;

use common::*;
use x509kit::oids;

/// Every table entry: name, arcs, constant. The arcs are pinned here; a 27-entry random sample was recomputed from
/// the RFC text (`docs/notes/audit.md`).
const GOLD: &[(&str, &[u64], &[u64])] = &[
    (
        "id-ce-authorityKeyIdentifier",
        &[2, 5, 29, 35],
        oids::AUTHORITY_KEY_IDENTIFIER,
    ),
    (
        "id-ce-subjectKeyIdentifier",
        &[2, 5, 29, 14],
        oids::SUBJECT_KEY_IDENTIFIER,
    ),
    ("id-ce-keyUsage", &[2, 5, 29, 15], oids::KEY_USAGE),
    (
        "id-ce-privateKeyUsagePeriod",
        &[2, 5, 29, 16],
        oids::PRIVATE_KEY_USAGE_PERIOD,
    ),
    (
        "id-ce-certificatePolicies",
        &[2, 5, 29, 32],
        oids::CERTIFICATE_POLICIES,
    ),
    (
        "id-ce-policyMappings",
        &[2, 5, 29, 33],
        oids::POLICY_MAPPINGS,
    ),
    (
        "id-ce-subjectAltName",
        &[2, 5, 29, 17],
        oids::SUBJECT_ALT_NAME,
    ),
    (
        "id-ce-issuerAltName",
        &[2, 5, 29, 18],
        oids::ISSUER_ALT_NAME,
    ),
    (
        "id-ce-subjectDirectoryAttributes",
        &[2, 5, 29, 9],
        oids::SUBJECT_DIRECTORY_ATTRIBUTES,
    ),
    (
        "id-ce-basicConstraints",
        &[2, 5, 29, 19],
        oids::BASIC_CONSTRAINTS,
    ),
    (
        "id-ce-nameConstraints",
        &[2, 5, 29, 30],
        oids::NAME_CONSTRAINTS,
    ),
    (
        "id-ce-policyConstraints",
        &[2, 5, 29, 36],
        oids::POLICY_CONSTRAINTS,
    ),
    (
        "id-ce-cRLDistributionPoints",
        &[2, 5, 29, 31],
        oids::CRL_DISTRIBUTION_POINTS,
    ),
    ("id-ce-extKeyUsage", &[2, 5, 29, 37], oids::EXT_KEY_USAGE),
    (
        "id-ce-inhibitAnyPolicy",
        &[2, 5, 29, 54],
        oids::INHIBIT_ANY_POLICY,
    ),
    ("id-ce-freshestCRL", &[2, 5, 29, 46], oids::FRESHEST_CRL),
    ("id-ce-cRLNumber", &[2, 5, 29, 20], oids::CRL_NUMBER),
    (
        "id-ce-issuingDistributionPoint",
        &[2, 5, 29, 28],
        oids::ISSUING_DISTRIBUTION_POINT,
    ),
    (
        "id-ce-deltaCRLIndicator",
        &[2, 5, 29, 27],
        oids::DELTA_CRL_INDICATOR,
    ),
    ("id-ce-cRLReasons", &[2, 5, 29, 21], oids::CRL_REASONS),
    (
        "id-ce-certificateIssuer",
        &[2, 5, 29, 29],
        oids::CERTIFICATE_ISSUER,
    ),
    (
        "id-ce-holdInstructionCode",
        &[2, 5, 29, 23],
        oids::HOLD_INSTRUCTION_CODE,
    ),
    (
        "id-ce-invalidityDate",
        &[2, 5, 29, 24],
        oids::INVALIDITY_DATE,
    ),
    ("anyPolicy", &[2, 5, 29, 32, 0], oids::ANY_POLICY),
    (
        "anyExtendedKeyUsage",
        &[2, 5, 29, 37, 0],
        oids::ANY_EXTENDED_KEY_USAGE,
    ),
    ("id-ce-noRevAvail", &[2, 5, 29, 56], oids::NO_REV_AVAIL),
    (
        "id-on-SmtpUTF8Mailbox",
        &[1, 3, 6, 1, 5, 5, 7, 8, 9],
        oids::ID_ON_SMTP_UTF8_MAILBOX,
    ),
    (
        "id-alg-unsigned",
        &[1, 3, 6, 1, 5, 5, 7, 6, 36],
        oids::ID_ALG_UNSIGNED,
    ),
    (
        "id-rdna-unsigned",
        &[1, 3, 6, 1, 5, 5, 7, 25, 1],
        oids::ID_RDNA_UNSIGNED,
    ),
    (
        "id-pe-authorityInfoAccess",
        &[1, 3, 6, 1, 5, 5, 7, 1, 1],
        oids::AUTHORITY_INFO_ACCESS,
    ),
    (
        "id-pe-subjectInfoAccess",
        &[1, 3, 6, 1, 5, 5, 7, 1, 11],
        oids::SUBJECT_INFO_ACCESS,
    ),
    ("id-qt-cps", &[1, 3, 6, 1, 5, 5, 7, 2, 1], oids::QT_CPS),
    (
        "id-qt-unotice",
        &[1, 3, 6, 1, 5, 5, 7, 2, 2],
        oids::QT_UNOTICE,
    ),
    (
        "id-kp-serverAuth",
        &[1, 3, 6, 1, 5, 5, 7, 3, 1],
        oids::KP_SERVER_AUTH,
    ),
    (
        "id-kp-clientAuth",
        &[1, 3, 6, 1, 5, 5, 7, 3, 2],
        oids::KP_CLIENT_AUTH,
    ),
    (
        "id-kp-codeSigning",
        &[1, 3, 6, 1, 5, 5, 7, 3, 3],
        oids::KP_CODE_SIGNING,
    ),
    (
        "id-kp-emailProtection",
        &[1, 3, 6, 1, 5, 5, 7, 3, 4],
        oids::KP_EMAIL_PROTECTION,
    ),
    (
        "id-kp-timeStamping",
        &[1, 3, 6, 1, 5, 5, 7, 3, 8],
        oids::KP_TIME_STAMPING,
    ),
    (
        "id-kp-OCSPSigning",
        &[1, 3, 6, 1, 5, 5, 7, 3, 9],
        oids::KP_OCSP_SIGNING,
    ),
    ("id-ad-ocsp", &[1, 3, 6, 1, 5, 5, 7, 48, 1], oids::AD_OCSP),
    (
        "id-ad-caIssuers",
        &[1, 3, 6, 1, 5, 5, 7, 48, 2],
        oids::AD_CA_ISSUERS,
    ),
    (
        "id-ad-timeStamping",
        &[1, 3, 6, 1, 5, 5, 7, 48, 3],
        oids::AD_TIME_STAMPING,
    ),
    (
        "id-ad-caRepository",
        &[1, 3, 6, 1, 5, 5, 7, 48, 5],
        oids::AD_CA_REPOSITORY,
    ),
    ("id-at-name", &[2, 5, 4, 41], oids::AT_NAME),
    ("id-at-surname", &[2, 5, 4, 4], oids::AT_SURNAME),
    ("id-at-givenName", &[2, 5, 4, 42], oids::AT_GIVEN_NAME),
    ("id-at-initials", &[2, 5, 4, 43], oids::AT_INITIALS),
    (
        "id-at-generationQualifier",
        &[2, 5, 4, 44],
        oids::AT_GENERATION_QUALIFIER,
    ),
    ("id-at-commonName", &[2, 5, 4, 3], oids::AT_COMMON_NAME),
    ("id-at-localityName", &[2, 5, 4, 7], oids::AT_LOCALITY_NAME),
    (
        "id-at-stateOrProvinceName",
        &[2, 5, 4, 8],
        oids::AT_STATE_OR_PROVINCE_NAME,
    ),
    (
        "id-at-organizationName",
        &[2, 5, 4, 10],
        oids::AT_ORGANIZATION_NAME,
    ),
    (
        "id-at-organizationalUnitName",
        &[2, 5, 4, 11],
        oids::AT_ORGANIZATIONAL_UNIT_NAME,
    ),
    ("id-at-title", &[2, 5, 4, 12], oids::AT_TITLE),
    ("id-at-dnQualifier", &[2, 5, 4, 46], oids::AT_DN_QUALIFIER),
    ("id-at-countryName", &[2, 5, 4, 6], oids::AT_COUNTRY_NAME),
    ("id-at-serialNumber", &[2, 5, 4, 5], oids::AT_SERIAL_NUMBER),
    ("id-at-pseudonym", &[2, 5, 4, 65], oids::AT_PSEUDONYM),
    ("streetAddress", &[2, 5, 4, 9], oids::AT_STREET_ADDRESS),
    (
        "id-domainComponent",
        &[0, 9, 2342, 19200300, 100, 1, 25],
        oids::DOMAIN_COMPONENT,
    ),
    ("userId", &[0, 9, 2342, 19200300, 100, 1, 1], oids::USER_ID),
    (
        "id-emailAddress",
        &[1, 2, 840, 113549, 1, 9, 1],
        oids::EMAIL_ADDRESS,
    ),
    (
        "rsaEncryption",
        &[1, 2, 840, 113549, 1, 1, 1],
        oids::RSA_ENCRYPTION,
    ),
    (
        "md2WithRSAEncryption",
        &[1, 2, 840, 113549, 1, 1, 2],
        oids::MD2_WITH_RSA_ENCRYPTION,
    ),
    (
        "md5WithRSAEncryption",
        &[1, 2, 840, 113549, 1, 1, 4],
        oids::MD5_WITH_RSA_ENCRYPTION,
    ),
    (
        "sha1WithRSAEncryption",
        &[1, 2, 840, 113549, 1, 1, 5],
        oids::SHA1_WITH_RSA_ENCRYPTION,
    ),
    (
        "sha224WithRSAEncryption",
        &[1, 2, 840, 113549, 1, 1, 14],
        oids::SHA224_WITH_RSA_ENCRYPTION,
    ),
    (
        "sha256WithRSAEncryption",
        &[1, 2, 840, 113549, 1, 1, 11],
        oids::SHA256_WITH_RSA_ENCRYPTION,
    ),
    (
        "sha384WithRSAEncryption",
        &[1, 2, 840, 113549, 1, 1, 12],
        oids::SHA384_WITH_RSA_ENCRYPTION,
    ),
    (
        "sha512WithRSAEncryption",
        &[1, 2, 840, 113549, 1, 1, 13],
        oids::SHA512_WITH_RSA_ENCRYPTION,
    ),
    (
        "sha512-224WithRSAEncryption",
        &[1, 2, 840, 113549, 1, 1, 15],
        oids::SHA512_224_WITH_RSA_ENCRYPTION,
    ),
    (
        "sha512-256WithRSAEncryption",
        &[1, 2, 840, 113549, 1, 1, 16],
        oids::SHA512_256_WITH_RSA_ENCRYPTION,
    ),
    ("id-mgf1", &[1, 2, 840, 113549, 1, 1, 8], oids::ID_MGF1),
    (
        "id-RSASSA-PSS",
        &[1, 2, 840, 113549, 1, 1, 10],
        oids::ID_RSASSA_PSS,
    ),
    (
        "id-ecPublicKey",
        &[1, 2, 840, 10045, 2, 1],
        oids::ID_EC_PUBLIC_KEY,
    ),
    ("secp256r1", &[1, 2, 840, 10045, 3, 1, 7], oids::SECP256R1),
    ("secp384r1", &[1, 3, 132, 0, 34], oids::SECP384R1),
    ("secp521r1", &[1, 3, 132, 0, 35], oids::SECP521R1),
    (
        "ecdsa-with-SHA224",
        &[1, 2, 840, 10045, 4, 3, 1],
        oids::ECDSA_WITH_SHA224,
    ),
    (
        "ecdsa-with-SHA256",
        &[1, 2, 840, 10045, 4, 3, 2],
        oids::ECDSA_WITH_SHA256,
    ),
    (
        "ecdsa-with-SHA384",
        &[1, 2, 840, 10045, 4, 3, 3],
        oids::ECDSA_WITH_SHA384,
    ),
    (
        "ecdsa-with-SHA512",
        &[1, 2, 840, 10045, 4, 3, 4],
        oids::ECDSA_WITH_SHA512,
    ),
    ("id-X25519", &[1, 3, 101, 110], oids::ID_X25519),
    ("id-X448", &[1, 3, 101, 111], oids::ID_X448),
    ("id-Ed25519", &[1, 3, 101, 112], oids::ID_ED25519),
    ("id-Ed448", &[1, 3, 101, 113], oids::ID_ED448),
];

#[test]
fn oid_table_is_pinned_entry_by_entry() {
    assert_eq!(oids::TABLE.len(), GOLD.len());
    for (i, (name, arcs, konst)) in GOLD.iter().enumerate() {
        assert_eq!(oids::TABLE[i].name, *name);
        assert_eq!(oids::TABLE[i].arcs, *arcs, "{name}");
        assert_eq!(*konst, *arcs, "{name}");
        let bytes = oid_contents(arcs);
        let decoded = x509kit::ObjectIdentifier::decode(&bytes, berkit::Mode::Der).unwrap();
        assert!(oids::is(&decoded, arcs));
        assert_eq!(oids::name(&decoded), Some(*name));
        assert_eq!(oids::lookup(&decoded).map(|k| k.arcs), Some(*arcs));
    }
}

// ------------------------------------------------------------------ crl

use x509kit::crl::{CRL_NUMBER, ISSUING_DISTRIBUTION_POINT, MAX_ENTRY_EXTENSIONS, read_crl};
use x509kit::{Error, Policy, StructureKind};

fn crl_with(exts: &[Vec<u8>], revoked: Option<&[Vec<u8>]>) -> Vec<u8> {
    let sig = alg(ECDSA_SHA256, None);
    let mut parts: Vec<Vec<u8>> = vec![
        int(1),
        sig.clone(),
        name(&[cn("CRL Issuer")]),
        utc("261201000000Z"),
        utc("261231000000Z"),
    ];
    if let Some(r) = revoked {
        let refs: Vec<&[u8]> = r.iter().map(Vec::as_slice).collect();
        parts.push(seq(&refs));
    }
    let refs: Vec<&[u8]> = exts.iter().map(Vec::as_slice).collect();
    parts.push(ctx(0, true, &seq(&refs)));
    let prefs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    seq(&[&seq(&prefs), &sig, &bits(0, &[0xAB; 8])])
}

fn crl_number_ext() -> Vec<u8> {
    extension(CRL_NUMBER, false, &int(7))
}

fn kind_offset(e: Error) -> (StructureKind, usize) {
    match e {
        Error::Structure(s) => (s.kind, s.offset),
        Error::Der(d) => panic!("expected a structure error, got {d}"),
    }
}

/// Kills `crl.unparsed_is.first_none_true`: an extension element that is an empty SEQUENCE is `Unparsed` and has no
/// `extnID`, so it must not be taken for the extension being looked up.
#[test]
fn an_unparsed_extension_without_an_identifier_hides_nothing() {
    let der = crl_with(&[vec![0x30, 0x00], crl_number_ext()], None);
    let crl = read_crl(&der).unwrap();
    let n = crl.crl_number(&Policy::STRICT).unwrap().unwrap();
    assert_eq!(n.to_u64(), Some(7));
    // And an element whose first child is not an OID.
    let der = crl_with(&[seq(&[&int(1)]), crl_number_ext()], None);
    let crl = read_crl(&der).unwrap();
    assert!(crl.crl_number(&Policy::STRICT).unwrap().is_some());
    assert!(
        crl.tbs
            .issuing_distribution_point(&Policy::STRICT)
            .unwrap()
            .is_none()
    );
}

/// Kills `crl.locate.offset_n+1`: the error for an unparsable extension of the wanted identifier is at offset 0.
#[test]
fn an_unparsable_extension_of_the_wanted_identifier_is_an_error_at_octet_zero() {
    // An encoded default `critical FALSE` is unparsed under the strict policy.
    let bad = seq(&[
        &oid(ISSUING_DISTRIBUTION_POINT),
        &boolean(false),
        &octets(&seq(&[])),
    ]);
    let der = crl_with(&[bad, crl_number_ext()], None);
    let crl = read_crl(&der).unwrap();
    let err = crl
        .tbs
        .issuing_distribution_point(&Policy::STRICT)
        .unwrap_err();
    assert_eq!(kind_offset(err), (StructureKind::UnexpectedTag, 0));
    // A different identifier in the same state does not disturb the lookup.
    assert!(crl.crl_number(&Policy::STRICT).unwrap().is_some());
}

/// Kills `crl.MAX_ENTRY_EXTENSIONS.minus1` (the existing test uses the constant on both sides of the bound).
#[test]
fn an_entry_may_carry_exactly_thirty_two_extensions() {
    assert_eq!(MAX_ENTRY_EXTENSIONS, 32);
    let many = |n: u64| -> Vec<Vec<u8>> {
        (0..n)
            .map(|i| extension(&[1, 3, 6, 1, 4, 1, 99999, i], false, &octets(&seq(&[]))))
            .collect()
    };
    let entry = |n: u64| {
        let exts = many(n);
        let refs: Vec<&[u8]> = exts.iter().map(Vec::as_slice).collect();
        seq(&[&int(5), &utc("261101000000Z"), &seq(&refs)])
    };
    let ok = crl_with(&[crl_number_ext()], Some(&[entry(32)]));
    let crl = read_crl(&ok).unwrap();
    assert_eq!(crl.tbs.revoked.len(), 1);
    let bad = crl_with(&[crl_number_ext()], Some(&[entry(33)]));
    let err = read_crl(&bad).unwrap_err();
    assert_eq!(kind_offset(err).0, StructureKind::TooManyExtensions);
}

// ------------------------------------------------------------------ certificate reader and policy

use x509kit::display::{Iso, Rfc4514};
use x509kit::extvals::PolicyQualifierInfo;
use x509kit::extvals::{AuthorityInfoAccess, CertificatePolicies, CrlDistributionPoints};
use x509kit::extvals_more::{PrivateKeyUsagePeriod, Qualifier};
use x509kit::{
    Attribute, AttributeValue, GeneralName, KeyType, Name, ObjectIdentifier, SubjectPublicKeyInfo,
    Version, read, read_with,
};

fn leak_oid(arcs: &[u64]) -> ObjectIdentifier<'static> {
    ObjectIdentifier::decode(l(oid_contents(arcs)), berkit::Mode::Der).unwrap()
}

fn kind(e: Error) -> StructureKind {
    kind_offset(e).0
}

/// The same certificate with one more element after the signature.
fn with_extra_outer_element(der: &[u8]) -> Vec<u8> {
    let header = if der[1] & 0x80 == 0 {
        2
    } else {
        2 + usize::from(der[1] & 0x7f)
    };
    let mut body = der[header..].to_vec();
    body.extend([5, 0]);
    tlv(0x30, &body)
}

fn ext_oid(i: u64) -> Vec<u64> {
    vec![1, 3, 6, 1, 4, 1, 99999, i]
}

/// Kills `cert.Version.number.V1_to_0`, `V2_to_3`.
#[test]
fn version_numbers_are_one_two_three() {
    assert_eq!(Version::V1.number(), Some(1));
    assert_eq!(Version::V2.number(), Some(2));
    assert_eq!(Version::V3.number(), Some(3));
    assert_eq!(Version::Other(9).number(), None);
}

/// Kills `cert.read_with.drop_finished`, `cert.validity.drop_finished`, `cert.version_field.drop_finished`.
#[test]
fn a_surplus_element_is_refused_at_each_level_of_the_certificate() {
    let base = Cert::default().build();
    assert!(read(&base).is_ok());
    let err = read(&with_extra_outer_element(&base)).unwrap_err();
    assert_eq!(kind(err), StructureKind::ExtraField);

    let c = Cert {
        validity: seq(&[
            &utc("260101000000Z"),
            &utc("360101000000Z"),
            &utc("370101000000Z"),
        ]),
        ..Cert::default()
    };
    assert_eq!(
        kind(read(&c.build()).unwrap_err()),
        StructureKind::ExtraField
    );

    let c = Cert {
        version: Some(ctx(0, true, &cat(&[&int(2), &int(2)]))),
        ..Cert::default()
    };
    assert_eq!(
        kind(read(&c.build()).unwrap_err()),
        StructureKind::ExtraField
    );
    let c = Cert {
        version: Some(ctx(0, true, &cat(&[&int(2), &int(2)]))),
        ..Cert::default()
    };
    assert!(read_with(&c.build(), &Policy::LENIENT).is_err());
}

/// Kills `cert.tail.drop_unique_id_check` (issuer), `stage_2_to_1`, `stage_lt_to_le`.
#[test]
fn optional_fields_follow_the_version_and_the_order_and_appear_once() {
    let uid = ctx(1, false, &[0, 0xAA]);
    let sid = ctx(2, false, &[0, 0xBB]);
    let exts = ctx(
        3,
        true,
        &seq(&[&extension(&ext_oid(1), false, &octets(&[5, 0]))]),
    );
    let build = |version: Option<Vec<u8>>, tail: &[&[u8]]| {
        Cert {
            version,
            tail: tail.iter().map(|t| t.to_vec()).collect(),
            ..Cert::default()
        }
        .build()
    };
    // v1: neither unique identifier is allowed, and the issuer one is checked as well as the subject one.
    for t in [&uid, &sid] {
        let der = build(None, &[t]);
        assert_eq!(
            kind(read(&der).unwrap_err()),
            StructureKind::NotAllowedInVersion
        );
    }
    // A unique identifier whose unused-bit count is impossible is refused.
    let bad = ctx(1, false, &[9, 0]);
    assert!(read(&build(Some(ctx(0, true, &int(2))), &[&bad])).is_err());
    let bad = ctx(2, false, &[9, 0]);
    assert!(read(&build(Some(ctx(0, true, &int(2))), &[&bad])).is_err());
    // Order and repetition.
    let v3 = || Some(ctx(0, true, &int(2)));
    assert!(read(&build(v3(), &[&uid, &sid, &exts])).is_ok());
    assert!(read(&build(v3(), &[&uid, &uid])).is_err());
    assert!(read(&build(v3(), &[&sid, &sid])).is_err());
    assert!(read(&build(v3(), &[&exts, &exts])).is_err());
    assert!(read(&build(v3(), &[&sid, &uid])).is_err());
    assert!(read(&build(v3(), &[&exts, &sid])).is_err());
    // Even a second `[3]` under the lenient policy.
    assert!(read_with(&build(v3(), &[&exts, &exts]), &Policy::LENIENT).is_err());
}

/// Kills `policy.STRICT.max_extensions.minus1`, `policy.STRICT.max_depth.plus1`, `policy.LENIENT.unordered_false`.
#[test]
fn the_documented_policy_values_and_their_effect() {
    let strict = std::hint::black_box(Policy::STRICT);
    let lenient = std::hint::black_box(Policy::LENIENT);
    assert_eq!(strict.max_extensions, 1024);
    assert_eq!(strict.limits.max_depth, 32);
    assert_eq!(strict.limits.max_content_length, 1 << 24);
    assert_eq!(Policy::default(), strict);
    assert!(!strict.accept_any_version);
    assert!(!strict.accept_unordered_set_of);
    assert!(!strict.accept_encoded_default_critical);
    assert!(lenient.accept_any_version);
    assert!(lenient.accept_unordered_set_of);
    assert!(lenient.accept_encoded_default_critical);
    assert_eq!(lenient.max_extensions, 1024);
    assert_eq!(lenient.limits, strict.limits);

    let many = |n: u64| {
        let exts: Vec<Vec<u8>> = (0..n)
            .map(|i| extension(&ext_oid(i), false, &octets(&[5, 0])))
            .collect();
        Cert::default().extensions(&exts).build()
    };
    let ok = many(1024);
    assert_eq!(read(&ok).unwrap().tbs.extensions.iter().count(), 1024);
    assert_eq!(
        kind(read(&many(1025)).unwrap_err()),
        StructureKind::TooManyExtensions
    );

    // The one policy flag the strict default turns off and the lenient one turns on.
    let two = rdn_raw(&[
        atv(oids::AT_ORGANIZATION_NAME, &utf8("b")),
        atv(oids::AT_COMMON_NAME, &utf8("a")),
    ]);
    let c = Cert {
        subject: name(&[two]),
        ..Cert::default()
    }
    .build();
    assert_eq!(kind(read(&c).unwrap_err()), StructureKind::SetOfOrder);
    assert!(read_with(&c, &Policy::LENIENT).is_ok());
}

// ------------------------------------------------------------------ time

/// Kills `time.civil.minute_mod_3599`: the last second of an hour has minute 59.
#[test]
fn civil_fields_at_the_end_of_an_hour_and_a_day() {
    for (text, want) in [
        ("260101005959Z", "2026-01-01T00:59:59Z"),
        ("260101235959Z", "2026-01-01T23:59:59Z"),
        ("260101120000Z", "2026-01-01T12:00:00Z"),
        ("251231235958Z", "2025-12-31T23:59:58Z"),
        ("260301000000Z", "2026-03-01T00:00:00Z"),
        ("240229130059Z", "2024-02-29T13:00:59Z"),
    ] {
        let c = Cert {
            validity: seq(&[&utc(text), &utc("360101000000Z")]),
            ..Cert::default()
        }
        .build();
        let cert = read(&c).unwrap();
        let t = cert.tbs.validity.not_before;
        assert_eq!(Iso(t).to_string(), want);
        let civil = t.civil();
        assert_eq!(
            (civil.hour, civil.minute, civil.second),
            (
                want[11..13].parse().unwrap(),
                want[14..16].parse().unwrap(),
                want[17..19].parse().unwrap()
            )
        );
    }
}

// ------------------------------------------------------------------ names and display

/// Kills `display.Rfc4514.skip_gt_1`: one name more than the table holds already prints the elision.
#[test]
fn one_name_over_the_table_prints_the_elision_note() {
    let build = |n: usize| {
        let rdns: Vec<Vec<u8>> = (0..n).map(|i| cn(&format!("n{i}"))).collect();
        name(&rdns)
    };
    let policy = Policy::STRICT;
    let exact = build(x509kit::display::MAX_RDNS);
    let text = Rfc4514(Name::decode(&exact, &policy).unwrap()).to_string();
    assert!(!text.contains("elided"));
    assert!(text.starts_with("CN=n255,"));
    assert!(text.ends_with(",CN=n0"));
    let over = build(x509kit::display::MAX_RDNS + 1);
    let text = Rfc4514(Name::decode(&over, &policy).unwrap()).to_string();
    assert!(text.ends_with(",<1 more elided>"), "{text}");
    assert!(text.starts_with("CN=n256,"));
    assert!(text.contains(",CN=n1,"));
    assert!(!text.contains("CN=n0"));
}

/// Kills `name.typed_value.class_or_to_and`: a context-tagged primitive is not a string of its number.
#[test]
fn a_context_tagged_attribute_value_is_other_not_a_string() {
    let value: &[u8] = &[0x8C, 3, b'a', b'b', b'c'];
    let attr = Attribute {
        oid: leak_oid(oids::AT_COMMON_NAME),
        value,
    };
    assert_eq!(attr.typed_value().unwrap(), AttributeValue::Other(value));
    // A private-class tag of number 19 is not a PrintableString either.
    let value: &[u8] = &[0xD3, 1, b'a'];
    let attr = Attribute {
        oid: leak_oid(oids::AT_COMMON_NAME),
        value,
    };
    assert_eq!(attr.typed_value().unwrap(), AttributeValue::Other(value));
    // The universal ones are.
    let value = l(utf8("abc"));
    let attr = Attribute {
        oid: leak_oid(oids::AT_COMMON_NAME),
        value,
    };
    assert_eq!(attr.typed_value().unwrap(), AttributeValue::Utf8("abc"));
}

// ------------------------------------------------------------------ general names

/// Kills `general_name.otherName.drop_finished` and `general_name.directoryName.issuer_true`.
#[test]
fn other_name_has_two_parts_and_a_directory_name_may_be_empty() {
    let good = ctx(
        0,
        true,
        &cat(&[&oid(&[1, 2, 3, 4]), &ctx(0, true, &utf8("x"))]),
    );
    assert!(GeneralName::decode(&good, &Policy::STRICT).is_ok());
    let bad = ctx(
        0,
        true,
        &cat(&[&oid(&[1, 2, 3, 4]), &ctx(0, true, &utf8("x")), &null()]),
    );
    assert_eq!(
        kind(GeneralName::decode(&bad, &Policy::STRICT).unwrap_err()),
        StructureKind::ExtraField
    );
    // RFC 5280 4.1.2.6 lets a subject be empty and 4.2.1.6 puts a Name here: only the issuer must not be empty.
    let empty = ctx(4, true, &seq(&[]));
    match GeneralName::decode(&empty, &Policy::STRICT).unwrap() {
        GeneralName::DirectoryName(n) => assert!(n.is_empty()),
        other => panic!("{other:?}"),
    }
}

// ------------------------------------------------------------------ extension values

fn dp_seq(dps: &[Vec<u8>]) -> Vec<u8> {
    let refs: Vec<&[u8]> = dps.iter().map(Vec::as_slice).collect();
    seq(&refs)
}

/// Kills `extvals.distribution_point.drop_rdn_body`, `drop_finished_inner`, `reasons_not_named_bit_list`.
#[test]
fn distribution_point_details_are_checked() {
    let p = Policy::STRICT;
    let uri = ctx(0, true, &ctx(6, false, b"http://x/"));
    // fullName alone is fine.
    let ok = dp_seq(&[seq(&[&ctx(0, true, &uri)])]);
    assert!(CrlDistributionPoints::decode(&ok, &p).is_ok());
    // nameRelativeToCRLIssuer is an RDN: an empty one is refused, a good one is accepted.
    let rel = |rdn_content: &[u8]| dp_seq(&[seq(&[&ctx(0, true, &ctx(1, true, rdn_content))])]);
    assert_eq!(
        kind(CrlDistributionPoints::decode(&rel(&[]), &p).unwrap_err()),
        StructureKind::EmptyRelativeDistinguishedName
    );
    assert!(
        CrlDistributionPoints::decode(&rel(&atv(oids::AT_COMMON_NAME, &utf8("a"))), &p).is_ok()
    );
    // The explicit [0] wrapper holds exactly one name.
    let two = dp_seq(&[seq(&[&ctx(0, true, &cat(&[&uri, &uri]))])]);
    assert_eq!(
        kind(CrlDistributionPoints::decode(&two, &p).unwrap_err()),
        StructureKind::ExtraField
    );
    // reasons is a named bit list: no trailing zero bit.
    let reasons = |content: &[u8]| dp_seq(&[seq(&[&ctx(1, false, content)])]);
    assert!(CrlDistributionPoints::decode(&reasons(&[7, 0x80]), &p).is_ok());
    assert!(CrlDistributionPoints::decode(&reasons(&[0, 0x80]), &p).is_err());
}

/// Kills `extvals.access_description.drop_finished`.
#[test]
fn an_access_description_has_two_components() {
    let p = Policy::STRICT;
    let loc = ctx(6, false, b"http://x/");
    let one = |parts: &[&[u8]]| seq(&[&seq(parts)]);
    let good = one(&[&oid(oids::AD_OCSP), &loc]);
    assert!(AuthorityInfoAccess::decode(&good, &p).is_ok());
    let bad = one(&[&oid(oids::AD_OCSP), &loc, &loc]);
    assert_eq!(
        kind(AuthorityInfoAccess::decode(&bad, &p).unwrap_err()),
        StructureKind::ExtraField
    );
}

/// Kills `extvals.policy_information.drop_finished`.
#[test]
fn a_policy_information_ends_after_its_qualifiers() {
    let p = Policy::STRICT;
    let q = seq(&[&seq(&[&oid(oids::QT_CPS), &ia5("http://x/")])]);
    let info = |parts: &[&[u8]]| seq(&[&seq(parts)]);
    let good = info(&[&oid(&[2, 23, 140, 1, 2, 1]), &q]);
    assert!(CertificatePolicies::decode(&good, &p).is_ok());
    let bad = info(&[&oid(&[2, 23, 140, 1, 2, 1]), &q, &q]);
    assert_eq!(
        kind(CertificatePolicies::decode(&bad, &p).unwrap_err()),
        StructureKind::ExtraField
    );
}

/// Kills `extvals_more.implicit_generalized.offset_sub`.
#[test]
fn a_private_key_usage_period_with_no_such_day_points_at_the_contents() {
    let value = seq(&[&ctx(0, false, b"20260230000000Z")]);
    let err = PrivateKeyUsagePeriod::decode(&value, &Policy::STRICT).unwrap_err();
    // 2 octets of SEQUENCE header and 2 of the [0] header.
    assert_eq!(kind_offset(err), (StructureKind::NotACalendarDate, 4));
    let ok = seq(&[&ctx(0, false, b"20260228000000Z")]);
    assert!(PrivateKeyUsagePeriod::decode(&ok, &Policy::STRICT).is_ok());
}

/// Kills `extvals_more.display_text.class_or_to_and`: a context-tagged primitive is not a `DisplayText`.
#[test]
fn explicit_text_must_be_a_universal_primitive_string() {
    let notice = |text: &[u8]| {
        let qualifier = l(seq(&[text]));
        PolicyQualifierInfo {
            id: leak_oid(oids::QT_UNOTICE),
            qualifier,
        }
        .typed(&Policy::STRICT)
    };
    match notice(&utf8("hi")).unwrap() {
        Qualifier::UserNotice(n) => assert!(n.explicit_text.is_some()),
        other => panic!("{other:?}"),
    }
    // [12] primitive has the number of UTF8String but is a context tag; [22] likewise for IA5String.
    for text in [&[0x8C, 2, b'h', b'i'][..], &[0x96, 2, b'h', b'i'][..]] {
        assert_eq!(
            kind(notice(text).unwrap_err()),
            StructureKind::UnexpectedTag
        );
    }
}

// ------------------------------------------------------------------ keys and algorithms

/// Kills `algorithms_more.key_type.shake_or_to_and`.
#[test]
fn rsassa_pss_shake_keys_are_rsa_pss_keys() {
    for last in [29u64, 30, 31] {
        let arcs = [1, 3, 6, 1, 5, 5, 7, 6, last];
        let der = seq(&[&alg(&arcs, None), &bits(0, &[1, 2, 3])]);
        let spki = SubjectPublicKeyInfo::decode(&der).unwrap();
        let want = if last == 29 {
            None
        } else {
            Some(KeyType::RsaPss)
        };
        assert_eq!(spki.key_type(), want, "{arcs:?}");
    }
    let der = seq(&[&alg(oids::ID_RSASSA_PSS, None), &bits(0, &[1, 2, 3])]);
    assert_eq!(
        SubjectPublicKeyInfo::decode(&der).unwrap().key_type(),
        Some(KeyType::RsaPss)
    );
}

/// Kills `keys.offset_in.fallback_1`: an algorithm identifier not inside the encoding is reported at octet 0.
#[test]
fn a_foreign_algorithm_identifier_is_reported_at_octet_zero() {
    let a = seq(&[&alg(oids::ID_ED25519, None), &bits(0, &[7; 32])]);
    let b = seq(&[
        &alg(oids::RSA_ENCRYPTION, Some(&null())),
        &bits(0, &[7; 32]),
    ]);
    let (a, b) = (l(a), l(b));
    let sa = SubjectPublicKeyInfo::decode(a).unwrap();
    let sb = SubjectPublicKeyInfo::decode(b).unwrap();
    let mixed = SubjectPublicKeyInfo {
        encoding: sa.encoding,
        algorithm: sb.algorithm,
        public_key: sa.public_key,
    };
    let err = mixed.ec_public_key().unwrap_err();
    assert_eq!(kind_offset(err), (StructureKind::WrongKeyAlgorithm, 0));
}

/// Kills `keys.ec_public_key.params_oid_error_offset_sub`: a bad curve identifier is reported inside the SPKI.
#[test]
fn a_bad_curve_identifier_error_is_counted_from_the_start_of_the_spki() {
    // An arc left open at the end of the contents.
    let bad_oid = [0x06, 0x03, 0x2B, 0x81, 0x80];
    let alg_id = seq(&[&oid(oids::ID_EC_PUBLIC_KEY), &bad_oid]);
    let der = seq(&[&alg_id, &bits(0, &[4; 65])]);
    let spki = SubjectPublicKeyInfo::decode(&der).unwrap();
    let err = spki.ec_public_key().unwrap_err();
    let inner = ObjectIdentifier::decode(&bad_oid[2..], berkit::Mode::Der).unwrap_err();
    let params_at = der.windows(5).position(|w| w == bad_oid).unwrap();
    match err {
        Error::Der(e) => assert_eq!(e.offset, params_at + 2 + inner.offset),
        Error::Structure(s) => panic!("{s:?}"),
    }
}

// ------------------------------------------------------------------ evidence for the equivalence arguments

/// Evidence for the `time.civil_from_days.fallback` equivalents (`unwrap_or(1)` for month and day): the month is
/// 1 to 12 and the day 1 to 31 for every day in a range far wider than a certificate can name, and the two
/// conversions are inverses, so the fallbacks are never taken.
#[test]
fn calendar_conversions_are_inverse_and_in_range() {
    let mut days = -800_000i64;
    while days <= 800_000 {
        let (y, m, d) = x509kit::civil_from_days(days);
        assert!((1..=12).contains(&m) && (1..=31).contains(&d), "{days}");
        assert_eq!(x509kit::days_from_civil(y, m, d), days);
        days += 1;
    }
    assert_eq!(x509kit::days_from_civil(1970, 1, 1), 0);
    assert_eq!(x509kit::days_from_civil(2000, 3, 1), 11_017);
    assert_eq!(x509kit::days_from_civil(2050, 1, 1) * 86_400, 2_524_608_000);
    assert_eq!(x509kit::civil_from_days(-1), (1969, 12, 31));
    assert_eq!(x509kit::civil_from_days(11_016), (2000, 2, 29));
}

/// Evidence for the `extvals_more.implicit_generalized.second_default` equivalent: the profile form always has
/// seconds, so the `unwrap_or` for a missing second is never taken.
#[test]
fn a_generalized_time_without_seconds_is_not_read() {
    for text in [&b"202602280000Z"[..], b"2026022800Z", b"20260228000000"] {
        let value = seq(&[&ctx(0, false, text)]);
        assert!(PrivateKeyUsagePeriod::decode(&value, &Policy::STRICT).is_err());
    }
}

// ------------------------------------------------------------------ hand-written mutants that survived

use x509kit::extvals::NameConstraints;

/// Kills `time.civil.truncating_division` and `time.civil.truncating_remainder`: instants before 1970.
#[test]
fn civil_fields_before_the_epoch_round_down() {
    for (text, want) in [
        ("691231235959Z", "1969-12-31T23:59:59Z"),
        ("500101000000Z", "1950-01-01T00:00:00Z"),
        ("500615123456Z", "1950-06-15T12:34:56Z"),
        ("700101000000Z", "1970-01-01T00:00:00Z"),
    ] {
        let c = Cert {
            validity: seq(&[&utc(text), &utc("360101000000Z")]),
            ..Cert::default()
        }
        .build();
        let t = read(&c).unwrap().tbs.validity.not_before;
        assert_eq!(Iso(t).to_string(), want);
    }
}

/// Kills `general_name.place_constraint.8_or_16` and `general_name.tag8_unexpected_to_unknown`.
#[test]
fn ip_address_lengths_differ_between_a_name_and_a_constraint() {
    let p = Policy::STRICT;
    let san = |n: usize| GeneralName::decode(l(ctx(7, false, &vec![1u8; n])), &p);
    for (n, ok) in [
        (4, true),
        (16, true),
        (8, false),
        (32, false),
        (0, false),
        (5, false),
    ] {
        assert_eq!(san(n).is_ok(), ok, "name of {n} octets");
    }
    let constraint = |n: usize| {
        let subtree = seq(&[&ctx(7, false, &vec![1u8; n])]);
        NameConstraints::decode(l(seq(&[&ctx(0, true, &subtree)])), &p)
    };
    for (n, ok) in [
        (8, true),
        (32, true),
        (4, false),
        (16, false),
        (0, false),
        (9, false),
    ] {
        assert_eq!(constraint(n).is_ok(), ok, "constraint of {n} octets");
    }
    // A known alternative number with the wrong form is an unexpected tag; an unknown number is unknown.
    assert_eq!(
        kind(GeneralName::decode(&ctx(8, true, &[0x2A]), &p).unwrap_err()),
        StructureKind::UnexpectedTag
    );
    assert_eq!(
        kind(GeneralName::decode(&ctx(9, false, &[0x2A]), &p).unwrap_err()),
        StructureKind::UnknownGeneralName
    );
}
