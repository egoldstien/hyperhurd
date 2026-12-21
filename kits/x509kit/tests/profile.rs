//! The optional profile lint (`x509kit::profile`): each rule fires on the case that breaks it, stays silent on the
//! nearest case that does not, and a clean certificate has no finding at all. Every case is built with the DER writer
//! of `tests/common`; the section each rule comes from is in `docs/notes/profile.md`.

mod common;

use common::{
    Cert, alg, atv, bits, boolean, cn, ctx, extension, gen_time, int, name, null, octets, oid, rdn,
    seq, tlv, utc,
};
use x509kit::oids;
use x509kit::profile::{Finding, Findings, Requirement, lint, lint_with};
use x509kit::{Policy, read, read_with};

use Finding::*;

const NONE: [&str; 0] = [];

fn ski() -> Vec<u8> {
    extension(oids::SUBJECT_KEY_IDENTIFIER, false, &octets(&[1; 20]))
}

fn aki() -> Vec<u8> {
    extension(
        oids::AUTHORITY_KEY_IDENTIFIER,
        false,
        &seq(&[&tlv(0x80, &[2; 20])]),
    )
}

fn key_usage(critical: bool, unused: u8, byte: u8) -> Vec<u8> {
    extension(oids::KEY_USAGE, critical, &bits(unused, &[byte]))
}

const DIGITAL_SIGNATURE: (u8, u8) = (7, 0x80);
const KEY_CERT_SIGN: (u8, u8) = (2, 0x04);
const CRL_SIGN: (u8, u8) = (1, 0x02);

fn ku(critical: bool, (unused, byte): (u8, u8)) -> Vec<u8> {
    key_usage(critical, unused, byte)
}

fn bc(critical: bool, ca: bool, path_len: Option<i64>) -> Vec<u8> {
    let mut parts: Vec<Vec<u8>> = Vec::new();
    if ca {
        parts.push(boolean(true));
    }
    if let Some(n) = path_len {
        parts.push(int(n));
    }
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    extension(oids::BASIC_CONSTRAINTS, critical, &seq(&refs))
}

fn san(critical: bool, names: &[Vec<u8>]) -> Vec<u8> {
    let refs: Vec<&[u8]> = names.iter().map(Vec::as_slice).collect();
    extension(oids::SUBJECT_ALT_NAME, critical, &seq(&refs))
}

fn dns(s: &str) -> Vec<u8> {
    tlv(0x82, s.as_bytes())
}

fn findings(cert: &Cert) -> Findings {
    let der = cert.build();
    let c = read(&der).expect("the fixture reads strict");
    lint(&c)
}

fn ids(cert: &Cert) -> Vec<&'static str> {
    findings(cert).iter().map(Finding::id).collect()
}

/// A certificate that breaks nothing: an end entity with the key identifiers and a critical key usage.
fn clean_end_entity() -> Cert {
    Cert::default().extensions(&[ski(), aki(), ku(true, DIGITAL_SIGNATURE)])
}

fn clean_ca() -> Cert {
    Cert::default().extensions(&[
        ski(),
        aki(),
        bc(true, true, Some(0)),
        ku(true, KEY_CERT_SIGN),
    ])
}

fn with(mut cert: Cert, tail: &[Vec<u8>]) -> Cert {
    cert.tail.splice(0..0, tail.iter().cloned());
    cert
}

#[test]
fn clean_certificates_have_no_finding() {
    assert_eq!(ids(&clean_end_entity()), Vec::<&str>::new());
    assert_eq!(ids(&clean_ca()), Vec::<&str>::new());
    assert!(findings(&clean_ca()).is_empty());
    // A self-issued CA need not carry an authority key identifier (RFC 5280 4.2.1.1 paragraph 2).
    let mut root =
        Cert::default().extensions(&[ski(), bc(true, true, None), ku(true, KEY_CERT_SIGN)]);
    root.issuer = root.subject.clone();
    assert_eq!(ids(&root), Vec::<&str>::new());
    // The same certificate with a different issuer is missing the identifier.
    assert_eq!(
        ids(&Cert::default().extensions(&[ski(), bc(true, true, None), ku(true, KEY_CERT_SIGN)])),
        ["missing-authority-key-identifier"]
    );
}

#[test]
fn serial_numbers_are_positive_and_at_most_20_octets() {
    let case = |contents: &[u8]| {
        let mut c = clean_end_entity();
        c.serial = tlv(0x02, contents);
        ids(&c)
    };
    let mut twenty = vec![0x7f];
    twenty.extend([0x11; 19]);
    assert_eq!(twenty.len(), 20);
    assert_eq!(case(&twenty), NONE);
    let mut twenty_one = vec![0x00, 0x80];
    twenty_one.extend([0x11; 19]);
    assert_eq!(twenty_one.len(), 21);
    assert_eq!(case(&twenty_one), ["serial-too-long"]);
    // 20 octets with the top bit set: negative, and not too long.
    let mut negative = vec![0x80];
    negative.extend([0x11; 19]);
    assert_eq!(case(&negative), ["serial-not-positive"]);
    assert_eq!(case(&[0]), ["serial-not-positive"]);
    assert_eq!(case(&[0xff]), ["serial-not-positive"]);
    assert_eq!(case(&[1]), NONE);
    assert_eq!(case(&[0x00, 0xff]), NONE);
    assert_eq!(case(&[0x7f]), NONE);
    // Both at once: 21 octets, the first of them 0xff (negative as encoded).
    let mut both = vec![0xff];
    both.extend([0x11; 20]);
    assert_eq!(case(&both), ["serial-too-long", "serial-not-positive"]);
}

#[test]
fn unique_identifiers_are_reported_either_way() {
    let issuer_id = tlv(0x81, &[0, 0xaa]);
    let subject_id = tlv(0x82, &[0, 0xbb]);
    let base = || clean_end_entity();
    assert_eq!(
        ids(&with(base(), std::slice::from_ref(&issuer_id))),
        ["unique-identifiers-present"]
    );
    assert_eq!(
        ids(&with(base(), std::slice::from_ref(&subject_id))),
        ["unique-identifiers-present"]
    );
    assert_eq!(
        ids(&with(base(), &[issuer_id, subject_id])),
        ["unique-identifiers-present"]
    );
}

#[test]
fn validity_dates_use_the_alternative_the_profile_names() {
    let case = |not_before: Vec<u8>, not_after: Vec<u8>| {
        let mut c = clean_end_entity();
        c.validity = seq(&[&not_before, &not_after]);
        ids(&c)
    };
    assert_eq!(case(utc("260101000000Z"), utc("491231235959Z")), NONE);
    assert_eq!(
        case(utc("260101000000Z"), gen_time("20500101000000Z")),
        NONE
    );
    assert_eq!(
        case(utc("260101000000Z"), gen_time("99991231235959Z")),
        NONE
    );
    // GeneralizedTime for 2049, and either field on its own.
    let bad = ["validity-time-encoding"];
    assert_eq!(case(utc("260101000000Z"), gen_time("20491231235959Z")), bad);
    assert_eq!(case(gen_time("20260101000000Z"), utc("360101000000Z")), bad);
    assert_eq!(
        case(gen_time("20260101000000Z"), gen_time("20360101000000Z")),
        bad
    );
}

#[test]
fn signature_algorithm_parameters_follow_the_algorithm() {
    let mut c = clean_end_entity();
    c.sig = alg(oids::ECDSA_WITH_SHA256, Some(&null()));
    assert_eq!(ids(&c), ["signature-algorithm-parameters"]);
    // NULL is required for md5WithRSA and sha1WithRSA and allowed for sha256WithRSA, and none is refused for DSA.
    for (arcs, params, bad) in [
        (oids::SHA256_WITH_RSA_ENCRYPTION, Some(null()), false),
        (oids::SHA256_WITH_RSA_ENCRYPTION, None, false),
        (oids::SHA1_WITH_RSA_ENCRYPTION, None, true),
        (oids::SHA1_WITH_RSA_ENCRYPTION, Some(null()), false),
        (oids::ID_ED25519, Some(null()), true),
        (oids::ID_ED25519, None, false),
    ] {
        let mut c = clean_end_entity();
        c.sig = alg(arcs, params.as_deref());
        assert_eq!(!ids(&c).is_empty(), bad, "{arcs:?}");
    }
    // An algorithm the table does not know is not judged.
    let mut c = clean_end_entity();
    c.sig = alg(&[1, 2, 3, 4, 5], Some(&null()));
    assert_eq!(ids(&c), NONE);
}

#[test]
fn legacy_string_types_are_reported_in_the_subject_and_the_issuer() {
    let legacy =
        |tag: u8, bytes: &[u8]| name(&[rdn(&[atv(oids::AT_COMMON_NAME, &tlv(tag, bytes))])]);
    for (tag, bytes) in [
        (0x14u8, &b"x"[..]),
        (0x1e, &[0u8, b'x'][..]),
        (0x1c, &[0u8, 0, 0, b'x'][..]),
    ] {
        let mut subject = clean_end_entity();
        subject.subject = legacy(tag, bytes);
        assert_eq!(ids(&subject), ["legacy-string-in-subject"], "{tag}");
        let mut issuer = clean_end_entity();
        issuer.issuer = legacy(tag, bytes);
        assert_eq!(ids(&issuer), ["legacy-string-in-issuer"], "{tag}");
    }
    // Printable, UTF-8 and IA5 are not legacy; a legacy value in a later attribute still counts.
    let mut c = clean_end_entity();
    c.subject = name(&[
        rdn(&[atv(oids::AT_COMMON_NAME, &common::printable("x"))]),
        rdn(&[
            atv(oids::AT_ORGANIZATION_NAME, &common::utf8("o")),
            atv(oids::EMAIL_ADDRESS, &common::ia5("a@b")),
        ]),
    ]);
    assert_eq!(ids(&c), NONE);
    c.subject = name(&[
        cn("first"),
        rdn(&[atv(oids::AT_ORGANIZATION_NAME, &tlv(0x14, b"o"))]),
    ]);
    assert_eq!(ids(&c), ["legacy-string-in-subject"]);
}

#[test]
fn an_extension_that_does_not_decode_is_a_finding_and_silences_its_rules() {
    // keyUsage with no bit set.
    let c = Cert::default().extensions(&[
        ski(),
        aki(),
        extension(oids::KEY_USAGE, true, &bits(0, &[0])),
    ]);
    // No bit set is also a value DER shortens to `00` (X.690 11.2.2 NOTE 2).
    assert_eq!(ids(&c), ["malformed-extension", "key-usage-not-minimal"]);
    // Unparsed by the strict reader: an encoded critical FALSE.
    let encoded_false = seq(&[
        &oid(oids::KEY_USAGE),
        &boolean(false),
        &octets(&bits(7, &[0x80])),
    ]);
    let c = Cert::default().extensions(&[ski(), aki(), encoded_false.clone()]);
    assert_eq!(ids(&c), ["malformed-extension"]);
    // The same certificate read leniently decodes it, and the lint then finds the key usage not critical.
    let der = c.build();
    let read_lenient = read_with(&der, &Policy::LENIENT).unwrap();
    assert_eq!(
        lint_with(&read_lenient, &Policy::LENIENT)
            .iter()
            .map(Finding::id)
            .collect::<Vec<_>>(),
        ["key-usage-not-critical"]
    );
    // A malformed basicConstraints does not make the lint guess about cA.
    let c = Cert::default().extensions(&[
        ski(),
        aki(),
        extension(oids::BASIC_CONSTRAINTS, true, &tlv(0x04, &[])),
        ku(true, KEY_CERT_SIGN),
    ]);
    assert_eq!(ids(&c), ["malformed-extension", "key-cert-sign-without-ca"]);
}

#[test]
fn an_empty_subject_needs_a_critical_subject_alt_name() {
    let empty = || Cert {
        subject: name(&[]),
        ..Cert::default()
    };
    let exts = |san_ext: Option<Vec<u8>>| {
        let mut v = vec![ski(), aki(), ku(true, DIGITAL_SIGNATURE)];
        v.extend(san_ext);
        v
    };
    assert_eq!(
        ids(&empty().extensions(&exts(None))),
        ["empty-subject-without-alt-name"]
    );
    assert_eq!(
        ids(&empty().extensions(&exts(Some(san(false, &[dns("a.example")]))))),
        ["empty-subject-alt-name-not-critical"]
    );
    assert_eq!(
        ids(&empty().extensions(&exts(Some(san(true, &[dns("a.example")]))))),
        NONE
    );
    // A named subject: a SAN is fine, and critical is advised against.
    assert_eq!(
        ids(&Cert::default().extensions(&exts(Some(san(false, &[dns("a.example")]))))),
        NONE
    );
    assert_eq!(
        ids(&Cert::default().extensions(&exts(Some(san(true, &[dns("a.example")]))))),
        ["alt-name-critical-with-subject"]
    );
    assert_eq!(
        Finding::AltNameCriticalWithSubject.requirement(),
        Requirement::Should
    );
}

#[test]
fn a_certificate_authority_has_a_name() {
    let mut c = clean_ca();
    c.subject = name(&[]);
    // No subjectAltName either, so both rules speak.
    assert_eq!(
        ids(&c),
        ["ca-subject-empty", "empty-subject-without-alt-name"]
    );
}

#[test]
fn alt_name_entries_must_not_be_empty() {
    let case =
        |names: &[Vec<u8>]| ids(&Cert::default().extensions(&[ski(), aki(), san(false, names)]));
    assert_eq!(
        case(&[dns("a"), tlv(0x81, b"a@b"), tlv(0x86, b"x:y")]),
        NONE
    );
    assert_eq!(case(&[tlv(0x81, b"")]), ["alt-name-empty-name"]);
    assert_eq!(case(&[tlv(0x82, b"")]), ["alt-name-empty-name"]);
    assert_eq!(case(&[tlv(0x86, b"")]), ["alt-name-empty-name"]);
    assert_eq!(case(&[dns("a"), tlv(0x86, b"")]), ["alt-name-empty-name"]);
    assert_eq!(case(&[dns(" ")]), ["alt-name-dns-space"]);
    assert_eq!(case(&[dns("a"), dns(" ")]), ["alt-name-dns-space"]);
    assert_eq!(case(&[dns("  ")]), NONE);
    assert_eq!(case(&[tlv(0x87, &[10, 0, 0, 1])]), NONE);
}

#[test]
fn basic_constraints_of_a_signing_ca_must_be_critical() {
    let case = |exts: &[Vec<u8>]| {
        let mut all = vec![ski(), aki()];
        all.extend(exts.iter().cloned());
        ids(&Cert::default().extensions(&all))
    };
    // Signing key (keyCertSign) or no key usage at all: critical is a MUST.
    assert_eq!(
        case(&[bc(false, true, None), ku(true, KEY_CERT_SIGN)]),
        ["basic-constraints-not-critical"]
    );
    assert_eq!(
        case(&[bc(false, true, None)]),
        ["basic-constraints-not-critical", "ca-without-key-usage"]
    );
    // A CA key used only for CRLs may carry it either way (4.2.1.9 paragraph 4).
    assert_eq!(case(&[bc(false, true, None), ku(true, CRL_SIGN)]), NONE);
    assert_eq!(case(&[bc(true, true, None), ku(true, KEY_CERT_SIGN)]), NONE);
    // basicConstraints that does not assert cA is never held to the CA rule, with or without a key usage.
    assert_eq!(case(&[bc(false, false, None)]), NONE);
    assert_eq!(
        case(&[bc(false, false, None), ku(true, KEY_CERT_SIGN)]),
        ["key-cert-sign-without-ca"]
    );
    // An end entity may carry it either way.
    assert_eq!(
        case(&[bc(false, false, None), ku(true, DIGITAL_SIGNATURE)]),
        NONE
    );
    assert_eq!(
        case(&[bc(true, false, None), ku(true, DIGITAL_SIGNATURE)]),
        NONE
    );
}

#[test]
fn key_cert_sign_needs_ca() {
    let case = |exts: &[Vec<u8>]| {
        let mut all = vec![ski(), aki()];
        all.extend(exts.iter().cloned());
        ids(&Cert::default().extensions(&all))
    };
    assert_eq!(
        case(&[ku(true, KEY_CERT_SIGN)]),
        ["key-cert-sign-without-ca"]
    );
    assert_eq!(
        case(&[bc(true, false, None), ku(true, KEY_CERT_SIGN)]),
        ["key-cert-sign-without-ca"]
    );
    assert_eq!(case(&[bc(true, true, None), ku(true, KEY_CERT_SIGN)]), NONE);
    assert_eq!(case(&[ku(true, CRL_SIGN)]), NONE);
}

#[test]
fn path_len_constraint_needs_ca_and_key_cert_sign() {
    let case = |exts: &[Vec<u8>]| {
        let mut all = vec![ski(), aki()];
        all.extend(exts.iter().cloned());
        ids(&Cert::default().extensions(&all))
    };
    assert_eq!(
        case(&[bc(true, true, Some(2)), ku(true, KEY_CERT_SIGN)]),
        NONE
    );
    assert_eq!(
        case(&[bc(true, true, Some(0)), ku(true, KEY_CERT_SIGN)]),
        NONE
    );
    assert_eq!(
        case(&[bc(true, false, Some(1)), ku(true, DIGITAL_SIGNATURE)]),
        ["path-len-without-ca"]
    );
    // pathLen without cA and with keyCertSign: both the missing cA and the keyCertSign-without-cA are named.
    assert_eq!(
        case(&[bc(true, false, Some(1)), ku(true, KEY_CERT_SIGN)]),
        ["key-cert-sign-without-ca", "path-len-without-ca"]
    );
    assert_eq!(
        case(&[bc(true, true, Some(1)), ku(true, CRL_SIGN)]),
        ["path-len-without-key-cert-sign"]
    );
    // Paragraph 5 counts an absent keyUsage as not asserting keyCertSign.
    assert_eq!(
        case(&[bc(true, true, Some(1))]),
        ["path-len-without-key-cert-sign", "ca-without-key-usage"]
    );
}

#[test]
fn key_usage_is_required_of_a_ca_and_advised_critical() {
    let case = |exts: &[Vec<u8>]| {
        let mut all = vec![ski(), aki()];
        all.extend(exts.iter().cloned());
        ids(&Cert::default().extensions(&all))
    };
    assert_eq!(
        case(&[ku(false, DIGITAL_SIGNATURE)]),
        ["key-usage-not-critical"]
    );
    assert_eq!(
        case(&[bc(true, true, None), ku(false, KEY_CERT_SIGN)]),
        ["key-usage-not-critical"]
    );
    assert_eq!(
        Finding::KeyUsageNotCritical.requirement(),
        Requirement::Should
    );
    assert_eq!(Finding::CaWithoutKeyUsage.requirement(), Requirement::Must);
}

#[test]
fn key_identifiers_are_present_where_the_profile_asks() {
    let case = |cert: Cert| ids(&cert);
    // A CA without a subject key identifier: a MUST; an end entity: a SHOULD.
    assert_eq!(
        case(Cert::default().extensions(&[aki(), bc(true, true, None), ku(true, KEY_CERT_SIGN)])),
        ["ca-without-subject-key-identifier"]
    );
    assert_eq!(
        case(Cert::default().extensions(&[aki(), ku(true, DIGITAL_SIGNATURE)])),
        ["end-entity-without-subject-key-identifier"]
    );
    assert_eq!(
        Finding::EndEntityWithoutSubjectKeyIdentifier.requirement(),
        Requirement::Should
    );
    // No extensions at all: no identifiers, and no authority key identifier for a different issuer.
    assert_eq!(
        case(Cert::default()),
        [
            "end-entity-without-subject-key-identifier",
            "missing-authority-key-identifier"
        ]
    );
    // An authority key identifier with only the issuer and serial pair has no keyIdentifier.
    let no_key_id = extension(
        oids::AUTHORITY_KEY_IDENTIFIER,
        false,
        &seq(&[&ctx(1, true, &tlv(0x82, b"ca.example")), &tlv(0x82, &[5])]),
    );
    assert_eq!(
        case(Cert::default().extensions(&[ski(), no_key_id, ku(true, DIGITAL_SIGNATURE)])),
        ["missing-authority-key-identifier"]
    );
    // Self-issued: nothing missing.
    let mut c = Cert::default().extensions(&[ski(), ku(true, DIGITAL_SIGNATURE)]);
    c.issuer = c.subject.clone();
    assert_eq!(case(c), NONE);
}

/// The extensions whose criticality the profile fixes, each with the finding its breach gives and the criticality
/// the rule wants. Values are not decodable on purpose: the criticality rule reads the flag and not the value.
const FIXED: &[(&[u64], Finding, bool)] = &[
    (
        oids::AUTHORITY_KEY_IDENTIFIER,
        AuthorityKeyIdentifierCritical,
        false,
    ),
    (
        oids::SUBJECT_KEY_IDENTIFIER,
        SubjectKeyIdentifierCritical,
        false,
    ),
    (oids::NAME_CONSTRAINTS, NameConstraintsNotCritical, true),
    (oids::POLICY_CONSTRAINTS, PolicyConstraintsNotCritical, true),
    (oids::INHIBIT_ANY_POLICY, InhibitAnyPolicyNotCritical, true),
    (oids::POLICY_MAPPINGS, PolicyMappingsNotCritical, true),
    (
        oids::SUBJECT_DIRECTORY_ATTRIBUTES,
        SubjectDirectoryAttributesCritical,
        false,
    ),
    (
        oids::AUTHORITY_INFO_ACCESS,
        AuthorityInfoAccessCritical,
        false,
    ),
    (oids::SUBJECT_INFO_ACCESS, SubjectInfoAccessCritical, false),
    (
        oids::CRL_DISTRIBUTION_POINTS,
        CrlDistributionPointsCritical,
        false,
    ),
    (oids::FRESHEST_CRL, FreshestCrlCritical, false),
    (oids::NO_REV_AVAIL, NoRevAvailCritical, false),
];

#[test]
fn criticality_of_the_fixed_extensions() {
    for (arcs, finding, wants_critical) in FIXED {
        for critical in [false, true] {
            let c = Cert::default().extensions(&[extension(arcs, critical, &seq(&[]))]);
            let found = findings(&c);
            assert_eq!(
                found.contains(*finding),
                critical != *wants_critical,
                "{arcs:?} critical={critical}"
            );
            // Only that extension's own rule fires on it (the value does not decode, which is its own finding).
            let others: Vec<_> = found
                .iter()
                .filter(|f| {
                    ![
                        *finding,
                        MalformedExtension,
                        MissingAuthorityKeyIdentifier,
                        EndEntityWithoutSubjectKeyIdentifier,
                    ]
                    .contains(f)
                })
                .collect();
            assert!(others.is_empty(), "{arcs:?}: {others:?}");
        }
    }
    // The requirement of each rule is the text's: SHOULD for the four that say SHOULD.
    for (_, finding, _) in FIXED {
        let should = matches!(
            finding,
            PolicyMappingsNotCritical | CrlDistributionPointsCritical
        );
        assert_eq!(
            finding.requirement() == Requirement::Should,
            should,
            "{finding:?}"
        );
    }
}

#[test]
fn a_critical_ext_key_usage_with_any_extended_key_usage_is_advised_against() {
    let eku = |critical: bool, purposes: &[&[u64]]| {
        let items: Vec<Vec<u8>> = purposes.iter().map(|p| oid(p)).collect();
        let refs: Vec<&[u8]> = items.iter().map(Vec::as_slice).collect();
        ids(&Cert::default().extensions(&[
            ski(),
            aki(),
            ku(true, DIGITAL_SIGNATURE),
            extension(oids::EXT_KEY_USAGE, critical, &seq(&refs)),
        ]))
    };
    assert_eq!(
        eku(true, &[oids::ANY_EXTENDED_KEY_USAGE]),
        ["any-extended-key-usage-critical"]
    );
    assert_eq!(
        eku(true, &[oids::KP_SERVER_AUTH, oids::ANY_EXTENDED_KEY_USAGE]),
        ["any-extended-key-usage-critical"]
    );
    assert_eq!(eku(false, &[oids::ANY_EXTENDED_KEY_USAGE]), NONE);
    assert_eq!(eku(true, &[oids::KP_SERVER_AUTH]), NONE);
}

#[test]
fn no_rev_avail_excludes_cas_and_revocation_pointers() {
    let no_rev = |critical: bool| extension(oids::NO_REV_AVAIL, critical, &null());
    let crldp = extension(oids::CRL_DISTRIBUTION_POINTS, false, &seq(&[]));
    let freshest = extension(oids::FRESHEST_CRL, false, &seq(&[]));
    let aia = |method: &[u64]| {
        extension(
            oids::AUTHORITY_INFO_ACCESS,
            false,
            &seq(&[&seq(&[&oid(method), &tlv(0x86, b"http://ocsp.example")])]),
        )
    };
    let case = |exts: &[Vec<u8>]| {
        let mut all = vec![ski(), aki(), ku(true, DIGITAL_SIGNATURE)];
        all.extend(exts.iter().cloned());
        ids(&Cert::default().extensions(&all))
    };
    assert_eq!(case(&[no_rev(false)]), NONE);
    assert_eq!(case(&[no_rev(true)]), ["no-rev-avail-critical"]);
    assert_eq!(
        case(&[no_rev(false), aia(oids::AD_CA_ISSUERS)]),
        NONE,
        "an AIA that names no OCSP responder is allowed"
    );
    assert_eq!(
        case(&[no_rev(false), aia(oids::AD_OCSP)]),
        ["no-rev-avail-with-revocation-info"]
    );
    assert_eq!(
        case(&[no_rev(false), crldp.clone()]),
        ["malformed-extension", "no-rev-avail-with-revocation-info"]
    );
    assert_eq!(
        case(&[no_rev(false), freshest]),
        ["malformed-extension", "no-rev-avail-with-revocation-info"]
    );
    // Without noRevAvail the same extensions say nothing of the kind.
    assert_eq!(case(&[aia(oids::AD_OCSP)]), NONE);
    // A CA certificate.
    let ca = Cert::default().extensions(&[
        ski(),
        aki(),
        bc(true, true, None),
        ku(true, KEY_CERT_SIGN),
        no_rev(false),
    ]);
    assert_eq!(ids(&ca), ["no-rev-avail-in-ca"]);
    assert_eq!(Finding::NoRevAvailCritical.requirement(), Requirement::Must);
}

#[test]
fn the_catalogue_is_consistent() {
    let all = Finding::ALL;
    assert_eq!(all.len(), 56);
    for (i, a) in all.iter().enumerate() {
        assert!(
            a.id().chars().all(|c| c.is_ascii_lowercase() || c == '-'),
            "{a:?}"
        );
        assert!(
            [
                "RFC 5280 ",
                "RFC 9608 ",
                "RFC 9881 ",
                "RFC 9935 ",
                "RFC 9909 "
            ]
            .iter()
            .any(|p| a.anchor().starts_with(p)),
            "{a:?}"
        );
        assert!(a.description().ends_with('.'), "{a:?}");
        for b in &all[i + 1..] {
            assert_ne!(a.id(), b.id());
            assert_ne!(a, b);
        }
    }
    // The rules the text puts as SHOULD, and no others.
    let should: Vec<_> = all
        .iter()
        .filter(|f| f.requirement() == Requirement::Should)
        .copied()
        .collect();
    assert_eq!(
        should,
        [
            LegacyStringInSubject,
            LegacyStringInIssuer,
            AltNameCriticalWithSubject,
            KeyUsageNotCritical,
            EndEntityWithoutSubjectKeyIdentifier,
            PolicyMappingsNotCritical,
            CrlDistributionPointsCritical,
            AnyExtendedKeyUsageCritical,
        ]
    );
    // Findings is a set in the order of ALL.
    let c = Cert {
        serial: int(0),
        sig: alg(oids::ECDSA_WITH_SHA256, Some(&null())),
        ..Cert::default()
    };
    let f = findings(&c);
    assert_eq!(f.len(), 4);
    assert!(f.contains(SerialNotPositive));
    assert!(f.contains(SignatureAlgorithmParameters));
    assert!(!f.contains(SerialTooLong));
    let order: Vec<_> = f.iter().collect();
    assert_eq!(
        order,
        [
            SerialNotPositive,
            SignatureAlgorithmParameters,
            EndEntityWithoutSubjectKeyIdentifier,
            MissingAuthorityKeyIdentifier
        ]
    );
    assert_eq!((&f).into_iter().count(), 4);
    assert!(Findings::default().is_empty());
    assert_eq!(Findings::default().iter().count(), 0);
    assert_eq!(Findings::default().len(), 0);
}

#[test]
fn the_openssl_certificates_and_the_real_ones_lint_without_panicking() {
    // No claim is made about what they contain beyond this: every one that reads also lints, and the answer is
    // the same on a second run. `docs/notes/profile.md` tabulates what the findings were.
    let mut linted = 0;
    for entry in std::fs::read_dir(format!("{}/tests/data", env!("CARGO_MANIFEST_DIR"))).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|e| e != "der") {
            continue;
        }
        let der = std::fs::read(&path).unwrap();
        if let Ok(cert) = read(&der) {
            assert_eq!(lint(&cert), lint(&cert));
            linted += 1;
        }
    }
    assert!(linted > 40, "{linted}");
}

/// The size findings of a certificate whose subject, and then whose issuer, holds one attribute of this type with
/// this encoded value. The two must agree: the rules do not care which name carries the attribute.
fn size_ids(arcs: &[u64], value: &[u8]) -> Vec<&'static str> {
    let n = name(&[rdn(&[atv(arcs, value)])]);
    let mut subject = clean_end_entity();
    subject.subject = n.clone();
    let mut issuer = clean_end_entity();
    issuer.issuer = n;
    let only_sizes = |c: &Cert| {
        ids(c)
            .into_iter()
            .filter(|id| id.starts_with("size-"))
            .collect::<Vec<_>>()
    };
    let (s, i) = (only_sizes(&subject), only_sizes(&issuer));
    assert_eq!(s, i, "subject and issuer differ");
    s
}

#[test]
fn name_attributes_keep_to_the_size_constraints_of_appendix_a() {
    // The attribute type, the finding, the bound of A.1 paragraph 163 and the smallest size.
    let table: &[(&[u64], &str, usize, usize)] = &[
        (oids::AT_NAME, "size-ub-name", 32768, 1),
        (oids::AT_SURNAME, "size-ub-name", 32768, 1),
        (oids::AT_GIVEN_NAME, "size-ub-name", 32768, 1),
        (oids::AT_INITIALS, "size-ub-name", 32768, 1),
        (oids::AT_GENERATION_QUALIFIER, "size-ub-name", 32768, 1),
        (oids::AT_COMMON_NAME, "size-ub-common-name", 64, 1),
        (oids::AT_LOCALITY_NAME, "size-ub-locality-name", 128, 1),
        (
            oids::AT_STATE_OR_PROVINCE_NAME,
            "size-ub-state-name",
            128,
            1,
        ),
        (
            oids::AT_ORGANIZATION_NAME,
            "size-ub-organization-name",
            64,
            1,
        ),
        (
            oids::AT_ORGANIZATIONAL_UNIT_NAME,
            "size-ub-organizational-unit-name",
            64,
            1,
        ),
        (oids::AT_TITLE, "size-ub-title", 64, 1),
        (oids::AT_SERIAL_NUMBER, "size-ub-serial-number", 64, 1),
        (oids::AT_PSEUDONYM, "size-ub-pseudonym", 128, 1),
        (oids::AT_COUNTRY_NAME, "size-country-name", 2, 2),
    ];
    for &(arcs, id, max, min) in table {
        let text = |n: usize| common::printable(&"a".repeat(n));
        assert_eq!(size_ids(arcs, &text(max)), NONE, "{id} at {max}");
        assert_eq!(size_ids(arcs, &text(min)), NONE, "{id} at {min}");
        assert_eq!(size_ids(arcs, &text(max + 1)), [id], "{id} over {max}");
        assert_eq!(size_ids(arcs, &text(0)), [id], "{id} empty");
        if min > 1 {
            assert_eq!(size_ids(arcs, &text(min - 1)), [id], "{id} under {min}");
        }
    }
    // emailAddress is an IA5String of 1 to 255 characters.
    let mail = |n: usize| common::ia5(&"m".repeat(n));
    assert_eq!(size_ids(oids::EMAIL_ADDRESS, &mail(255)), NONE);
    assert_eq!(
        size_ids(oids::EMAIL_ADDRESS, &mail(256)),
        ["size-ub-emailaddress-length"]
    );
    assert_eq!(
        size_ids(oids::EMAIL_ADDRESS, &mail(0)),
        ["size-ub-emailaddress-length"]
    );
}

#[test]
fn sizes_are_counted_in_characters_by_string_type() {
    let cn_ids = |value: &[u8]| size_ids(oids::AT_COMMON_NAME, value);
    // UTF8String: 64 two-octet characters are 128 octets and within ub-common-name (A.1 paragraph 164).
    assert_eq!(cn_ids(&common::utf8(&"\u{e9}".repeat(64))), NONE);
    assert_eq!(
        cn_ids(&common::utf8(&"\u{e9}".repeat(65))),
        ["size-ub-common-name"]
    );
    // A four-octet character is one character.
    assert_eq!(cn_ids(&common::utf8(&"\u{1f600}".repeat(64))), NONE);
    // BMPString, two octets a character, and UniversalString, four.
    let bmp = |chars: usize| tlv(0x1e, &[0u8, b'x'].repeat(chars));
    let universal = |chars: usize| tlv(0x1c, &[0u8, 0, 0, b'x'].repeat(chars));
    assert_eq!(cn_ids(&bmp(64)), NONE);
    assert_eq!(cn_ids(&bmp(65)), ["size-ub-common-name"]);
    assert_eq!(cn_ids(&universal(64)), NONE);
    assert_eq!(cn_ids(&universal(65)), ["size-ub-common-name"]);
    // A BMPString or UniversalString that is not whole characters has no length to compare.
    assert_eq!(cn_ids(&tlv(0x1e, &[0u8; 131])), NONE);
    assert_eq!(cn_ids(&tlv(0x1c, &[0u8; 259])), NONE);
    // NumericString and IA5String count their octets.
    assert_eq!(cn_ids(&tlv(0x12, "1".repeat(64).as_bytes())), NONE);
    assert_eq!(
        cn_ids(&tlv(0x12, "1".repeat(65).as_bytes())),
        ["size-ub-common-name"]
    );
    assert_eq!(cn_ids(&common::ia5(&"a".repeat(64))), NONE);
    assert_eq!(
        cn_ids(&common::ia5(&"a".repeat(65))),
        ["size-ub-common-name"]
    );
    // TeletexString: an octet is not a character, so only the empty value is counted.
    assert_eq!(cn_ids(&tlv(0x14, &[b'x'; 200])), NONE);
    assert_eq!(cn_ids(&tlv(0x14, b"")), ["size-ub-common-name"]);
    // A value that breaks its alphabet, or is not a string, is not measured here.
    assert_eq!(cn_ids(&common::printable(&"@".repeat(65))), NONE);
    assert_eq!(cn_ids(&int(5)), NONE);
    // An attribute type without a bound is free: dnQualifier and domainComponent.
    let long = "a".repeat(5000);
    assert_eq!(
        size_ids(oids::AT_DN_QUALIFIER, &common::printable(&long)),
        NONE
    );
    assert_eq!(
        size_ids(&[0, 9, 2342, 19_200_300, 100, 1, 25], &common::ia5(&long)),
        NONE
    );
}

#[test]
fn a_size_finding_is_one_bit_however_many_attributes_break_it() {
    let long = common::utf8(&"a".repeat(65));
    let mut c = clean_end_entity();
    c.subject = name(&[
        rdn(&[atv(oids::AT_COMMON_NAME, &long)]),
        rdn(&[atv(oids::AT_COMMON_NAME, &long)]),
        rdn(&[atv(oids::AT_ORGANIZATION_NAME, &long)]),
    ]);
    c.issuer = name(&[rdn(&[atv(oids::AT_COMMON_NAME, &long)])]);
    assert_eq!(
        ids(&c),
        ["size-ub-common-name", "size-ub-organization-name"]
    );
    // Every size finding is a MUST: A.1 paragraph 162 says the bounds "MUST be regarded as mandatory".
    for f in [
        SizeName,
        SizeCommonName,
        SizeLocalityName,
        SizeStateName,
        SizeOrganizationName,
        SizeOrganizationalUnitName,
        SizeTitle,
        SizeSerialNumber,
        SizePseudonym,
        SizeEmailAddress,
        SizeCountryName,
    ] {
        assert_eq!(f.requirement(), Requirement::Must);
    }
}

/// A `cRLDistributionPoints` value with one distribution point per `reasons` bit string given.
fn crl_dp(reasons: &[Option<Vec<u8>>]) -> Vec<u8> {
    let points: Vec<Vec<u8>> = reasons
        .iter()
        .map(|r| {
            let name = ctx(
                0,
                true,
                &ctx(0, true, &tlv(0x86, b"http://crl.example/a.crl")),
            );
            match r {
                Some(content) => seq(&[&name, &tlv(0x81, content)]),
                None => seq(&[&name]),
            }
        })
        .collect();
    let refs: Vec<&[u8]> = points.iter().map(Vec::as_slice).collect();
    seq(&refs)
}

#[test]
fn a_named_bit_list_keeps_no_trailing_zero_bit() {
    // keyUsage: digitalSignature alone is `03 02 07 80`; the same bit with the pad moved is not minimal.
    let ku_ids = |critical: bool, unused: u8, data: &[u8]| {
        ids(&Cert::default().extensions(&[
            ski(),
            aki(),
            extension(oids::KEY_USAGE, critical, &bits(unused, data)),
        ]))
    };
    assert_eq!(ku_ids(true, 7, &[0x80]), NONE);
    // decipherOnly (bit 8) needs two octets and its last bit is set.
    assert_eq!(ku_ids(true, 7, &[0x00, 0x80]), NONE);
    // The 8-bit form of digitalSignature, 8 bits with seven zeros after the 1.
    assert_eq!(
        ku_ids(true, 0, &[0x80]),
        ["malformed-extension", "key-usage-not-minimal"]
    );
    // 9 bits with the ninth zero.
    assert_eq!(
        ku_ids(true, 7, &[0x80, 0x00]),
        ["malformed-extension", "key-usage-not-minimal"]
    );
    // 2 bits, `10`.
    assert_eq!(
        ku_ids(true, 6, &[0x80]),
        ["malformed-extension", "key-usage-not-minimal"]
    );
    // A non-zero unused bit is a different fault (X.690 11.2.1): malformed, not "not minimal".
    assert_eq!(ku_ids(true, 6, &[0x81]), ["malformed-extension"]);
    // A value that is not a primitive BIT STRING is only malformed.
    let not_bits = Cert::default().extensions(&[
        ski(),
        aki(),
        extension(oids::KEY_USAGE, true, &octets(&[0x00, 0x80, 0x00])),
    ]);
    assert_eq!(ids(&not_bits), ["malformed-extension"]);
    // The rule belongs to keyUsage: the same bit string under another extension is not its business.
    let other = Cert::default().extensions(&[
        ski(),
        aki(),
        ku(true, DIGITAL_SIGNATURE),
        extension(&[1, 2, 3, 4], false, &bits(0, &[0x80])),
    ]);
    assert_eq!(ids(&other), NONE);
    assert_eq!(KeyUsageNotMinimal.requirement(), Requirement::Must);

    // cRLDistributionPoints and freshestCRL: the `reasons` of any point.
    let crldp = |value: &[u8]| {
        ids(&Cert::default().extensions(&[
            ski(),
            aki(),
            ku(true, DIGITAL_SIGNATURE),
            extension(oids::CRL_DISTRIBUTION_POINTS, false, value),
        ]))
    };
    let freshest = |value: &[u8]| {
        ids(&Cert::default().extensions(&[
            ski(),
            aki(),
            ku(true, DIGITAL_SIGNATURE),
            extension(oids::FRESHEST_CRL, false, value),
        ]))
    };
    let minimal = vec![6, 0x40]; // keyCompromise: `01`
    let trailing = vec![5, 0x40]; // `010`
    assert_eq!(crldp(&crl_dp(&[None])), NONE);
    assert_eq!(crldp(&crl_dp(&[Some(minimal.clone())])), NONE);
    assert_eq!(
        crldp(&crl_dp(&[Some(trailing.clone())])),
        ["malformed-extension", "reason-flags-not-minimal"]
    );
    // The second point is the one at fault.
    assert_eq!(
        crldp(&crl_dp(&[Some(minimal.clone()), Some(trailing.clone())])),
        ["malformed-extension", "reason-flags-not-minimal"]
    );
    assert_eq!(freshest(&crl_dp(&[Some(minimal)])), NONE);
    // An element of the list that is not a SEQUENCE is not a distribution point, whatever it holds.
    assert_eq!(
        crldp(&seq(&[&tlv(0x31, &tlv(0x81, &[5, 0x40]))])),
        ["malformed-extension"]
    );
    assert_eq!(
        freshest(&crl_dp(&[Some(trailing)])),
        ["malformed-extension", "reason-flags-not-minimal"]
    );
    assert_eq!(ReasonFlagsNotMinimal.requirement(), Requirement::Must);
}
