//! The remaining extension decoders (M4): policyMappings, policyConstraints, inhibitAnyPolicy, subjectInfoAccess,
//! freshestCRL, privateKeyUsagePeriod, subjectDirectoryAttributes, the two policy qualifiers, the internationalized
//! name forms, noRevAvail and id-alg-unsigned.
//!
//! The values are built here with the test writer of `tests/common` from the ASN.1 of RFC 5280 A.1 and A.2,
//! RFC 9598 A, RFC 9608 5 and RFC 9925 A (read through `primarysource`; `docs/sources.md`), never with the crate;
//! the real-certificate checks read `tests/data/ec_full.der` and `tests/data/ext_more.der`, whose `openssl x509
//! -text` output is captured beside them (`docs/notes/oracles.md`).
#![allow(
    clippy::cast_possible_truncation,
    clippy::doc_markdown,
    clippy::explicit_iter_loop,
    clippy::items_after_statements,
    clippy::needless_pass_by_value,
    clippy::redundant_clone,
    clippy::too_many_lines,
    clippy::cast_sign_loss,
    clippy::similar_names,
    clippy::many_single_char_names
)]

mod common;

use berkit::Mode;
use common::*;
use x509kit::display::Rfc4514;
use x509kit::extvals::{
    AuthorityInfoAccess, CertificatePolicies, CrlDistributionPoints, DistributionPointName,
};
use x509kit::extvals_more::{
    DisplayText, InhibitAnyPolicy, NoRevAvail, PolicyConstraints, PolicyMappings,
    PrivateKeyUsagePeriod, Qualifier, SubjectDirectoryAttributes, UserNotice, a_labels,
    smtp_utf8_mailbox,
};
use x509kit::{
    AttributeValue, Decoded, Error, GeneralName, ObjectIdentifier, ParsedExtension, Policy,
    StructureKind, oids, read,
};

const P: Policy = Policy::STRICT;

fn kind(err: Error) -> Option<StructureKind> {
    match err {
        Error::Structure(s) => Some(s.kind),
        Error::Der(_) => None,
    }
}

fn oid_value(arcs: &[u64]) -> ObjectIdentifier<'static> {
    ObjectIdentifier::decode(l(oid_contents(arcs)), Mode::Der).unwrap()
}

/// Decode `value` as the extension with these arcs.
fn dec(arcs: &[u64], value: &[u8], policy: &Policy) -> Result<Decoded<'static>, Error> {
    let ext = ParsedExtension {
        oid: oid_value(arcs),
        critical: false,
        value: l(value.to_vec()),
    };
    ext.decode(policy)
}

fn ec_full() -> &'static [u8] {
    l(fixture("ec_full.der"))
}

fn ext_more() -> &'static [u8] {
    l(fixture("ext_more.der"))
}

fn oracle_text(name: &str) -> String {
    String::from_utf8(fixture(name))
        .unwrap()
        .replace("\r\n", "\n")
}

fn two_oids(a: &[u64], b: &[u64]) -> Vec<u8> {
    seq(&[&oid(a), &oid(b)])
}

#[test]
fn policy_mappings_structure() {
    // RFC 5280 4.2.1.5 paragraph 4: a CA may map p1 to p2 and also p1 to p1, two pairs with the same issuer policy.
    let p1: &[u64] = &[2, 16, 840, 1, 101, 3, 2, 1, 1];
    let p2: &[u64] = &[2, 16, 840, 1, 101, 3, 2, 1, 2];
    let value = seq(&[&two_oids(p1, p2), &two_oids(p1, p1)]);
    let m = PolicyMappings::decode(&value, &P).unwrap();
    let pairs: Vec<_> = m.iter().collect();
    assert_eq!(pairs.len(), 2);
    assert!(oids::is(&pairs[0].issuer_domain_policy, p1));
    assert!(oids::is(&pairs[0].subject_domain_policy, p2));
    assert!(oids::is(&pairs[1].issuer_domain_policy, p1));
    assert!(oids::is(&pairs[1].subject_domain_policy, p1));
    assert_eq!((&m).into_iter().count(), 2);
    // Dispatch by object identifier.
    let Decoded::PolicyMappings(d) = dec(oids::POLICY_MAPPINGS, &value, &P).unwrap() else {
        panic!("not decoded");
    };
    assert_eq!(d, m);

    // anyPolicy on either side is a validator's rule (RFC 5280 4.2.1.5 paragraph 3), not a read error.
    let any = seq(&[&two_oids(oids::ANY_POLICY, p1)]);
    assert!(PolicyMappings::decode(&any, &P).is_ok());

    // SIZE (1..MAX).
    let k = |v: &[u8]| PolicyMappings::decode(v, &P).map(|_| ()).map_err(kind);
    assert_eq!(k(&seq(&[])), Err(Some(StructureKind::EmptySequence)));
    // A pair needs two identifiers and takes no third.
    assert_eq!(
        k(&seq(&[&seq(&[&oid(p1)])])),
        Err(Some(StructureKind::MissingField))
    );
    assert_eq!(
        k(&seq(&[&seq(&[&oid(p1), &oid(p2), &oid(p1)])])),
        Err(Some(StructureKind::ExtraField))
    );
    assert_eq!(
        k(&seq(&[&seq(&[&oid(p1), &int(1)])])),
        Err(Some(StructureKind::UnexpectedTag))
    );
    // The pair is a SEQUENCE and so is the list; a SET is neither.
    assert_eq!(
        k(&seq(&[&set(&[&oid(p1), &oid(p2)])])),
        Err(Some(StructureKind::UnexpectedTag))
    );
    assert_eq!(
        k(&set(&[&two_oids(p1, p2)])),
        Err(Some(StructureKind::UnexpectedTag))
    );
    // Exactly one element: trailing octets and a truncated value are errors from berkit.
    let mut trailing = value.clone();
    trailing.push(0);
    assert!(k(&trailing).is_err());
    assert!(k(&value[..value.len() - 1]).is_err());
    assert!(k(&[]).is_err());

    // The real certificate: `X509v3 Policy Mappings: 1.2.3.4:1.2.3.5`.
    let c = read(ec_full()).unwrap();
    let e = c.tbs.extensions.find(oids::POLICY_MAPPINGS).unwrap();
    let Decoded::PolicyMappings(m) = e.decode(&P).unwrap() else {
        panic!("not decoded");
    };
    let pairs: Vec<_> = m.iter().collect();
    assert_eq!(pairs.len(), 1);
    assert!(oids::is(&pairs[0].issuer_domain_policy, &[1, 2, 3, 4]));
    assert!(oids::is(&pairs[0].subject_domain_policy, &[1, 2, 3, 5]));
    assert!(oracle_text("ec_full.txt").contains("1.2.3.4:1.2.3.5"));
}

#[test]
fn policy_constraints_and_inhibit_any_policy() {
    let k = |v: &[u8]| PolicyConstraints::decode(v, &P).map_err(kind);
    // SEQUENCE { [0] 2, [1] 1 }, the pair the OpenSSL fixture prints.
    let both = hex("30 06 80 01 02 81 01 01");
    assert_eq!(
        PolicyConstraints::decode(&both, &P).unwrap(),
        PolicyConstraints {
            require_explicit_policy: Some(2),
            inhibit_policy_mapping: Some(1)
        }
    );
    assert_eq!(
        PolicyConstraints::decode(&hex("30 03 80 01 00"), &P).unwrap(),
        PolicyConstraints {
            require_explicit_policy: Some(0),
            inhibit_policy_mapping: None
        }
    );
    assert_eq!(
        PolicyConstraints::decode(&hex("30 03 81 01 05"), &P).unwrap(),
        PolicyConstraints {
            require_explicit_policy: None,
            inhibit_policy_mapping: Some(5)
        }
    );
    // Dispatch.
    assert_eq!(
        dec(oids::POLICY_CONSTRAINTS, &both, &P).unwrap(),
        Decoded::PolicyConstraints(PolicyConstraints {
            require_explicit_policy: Some(2),
            inhibit_policy_mapping: Some(1)
        })
    );
    // RFC 5280 4.2.1.11 paragraph 5: an empty sequence is not issued; refused, as an empty nameConstraints is.
    assert_eq!(k(&hex("30 00")), Err(Some(StructureKind::NothingPresent)));
    // The module's order: [0] then [1].
    assert!(k(&hex("30 06 81 01 01 80 01 02")).is_err());
    // The same tag twice, a third component, a universal INTEGER, a constructed tag.
    assert!(k(&hex("30 06 80 01 02 80 01 02")).is_err());
    assert!(k(&hex("30 09 80 01 02 81 01 01 02 01 01")).is_err());
    assert!(k(&hex("30 03 02 01 02")).is_err());
    assert!(k(&hex("30 05 a0 03 02 01 02")).is_err());
    // INTEGER (0..MAX): negative refused, non-minimal refused, beyond u64 refused.
    assert_eq!(
        k(&hex("30 03 80 01 ff")),
        Err(Some(StructureKind::IntegerRange))
    );
    assert!(k(&hex("30 04 80 02 00 05")).is_err());
    assert_eq!(
        k(&hex("30 0c 80 0a 01 00 00 00 00 00 00 00 00 00")),
        Err(Some(StructureKind::IntegerRange))
    );
    assert_eq!(
        PolicyConstraints::decode(&hex("30 0b 80 09 00 ff ff ff ff ff ff ff ff"), &P)
            .unwrap()
            .require_explicit_policy,
        Some(u64::MAX)
    );
    // The value is exactly one element.
    assert!(k(&hex("30 03 80 01 02 00")).is_err());
    assert!(k(&hex("30 03 80 01")).is_err());

    // inhibitAnyPolicy ::= SkipCerts ::= INTEGER (0..MAX): a universal INTEGER, no tag change.
    let i = |v: &[u8]| InhibitAnyPolicy::decode(v, &P).map_err(kind);
    assert_eq!(
        InhibitAnyPolicy::decode(&hex("02 01 03"), &P).unwrap(),
        InhibitAnyPolicy { skip_certs: 3 }
    );
    assert_eq!(
        InhibitAnyPolicy::decode(&hex("02 01 00"), &P)
            .unwrap()
            .skip_certs,
        0
    );
    assert_eq!(
        dec(oids::INHIBIT_ANY_POLICY, &hex("02 02 01 2c"), &P).unwrap(),
        Decoded::InhibitAnyPolicy(InhibitAnyPolicy { skip_certs: 300 })
    );
    assert_eq!(i(&hex("02 01 ff")), Err(Some(StructureKind::IntegerRange)));
    assert_eq!(
        i(&hex("02 09 01 00 00 00 00 00 00 00 00")),
        Err(Some(StructureKind::IntegerRange))
    );
    assert!(i(&hex("02 02 00 05")).is_err());
    assert_eq!(i(&hex("80 01 03")), Err(Some(StructureKind::UnexpectedTag)));
    assert_eq!(
        i(&hex("30 03 02 01 03")),
        Err(Some(StructureKind::UnexpectedTag))
    );
    assert!(i(&hex("02 01 03 00")).is_err());
    assert!(i(&[]).is_err());

    // The real certificate: `Require Explicit Policy:2, Inhibit Policy Mapping:1` and `Inhibit Any Policy: 3`.
    let c = read(ec_full()).unwrap();
    assert_eq!(
        c.tbs
            .extensions
            .find(oids::POLICY_CONSTRAINTS)
            .unwrap()
            .decode(&P)
            .unwrap(),
        Decoded::PolicyConstraints(PolicyConstraints {
            require_explicit_policy: Some(2),
            inhibit_policy_mapping: Some(1)
        })
    );
    assert_eq!(
        c.tbs
            .extensions
            .find(oids::INHIBIT_ANY_POLICY)
            .unwrap()
            .decode(&P)
            .unwrap(),
        Decoded::InhibitAnyPolicy(InhibitAnyPolicy { skip_certs: 3 })
    );
    let text = oracle_text("ec_full.txt");
    assert!(text.contains("Require Explicit Policy:2, Inhibit Policy Mapping:1"));
    assert!(text.contains("X509v3 Inhibit Any Policy: \n                3"));
}

#[test]
fn subject_info_access_and_freshest_crl_dispatch() {
    // The real certificate (OpenSSL 3.5.6): caRepository and timeStamping descriptions, and a freshestCRL with
    // a fullName URI.
    let c = read(ext_more()).unwrap();
    let sia = c.tbs.extensions.find(oids::SUBJECT_INFO_ACCESS).unwrap();
    assert!(!sia.critical);
    let Decoded::SubjectInfoAccess(a) = sia.decode(&P).unwrap() else {
        panic!("not decoded");
    };
    let d: Vec<_> = a.iter().collect();
    assert_eq!(d.len(), 2);
    assert!(oids::is(&d[0].access_method, oids::AD_CA_REPOSITORY));
    assert_eq!(
        d[0].access_location,
        GeneralName::Uri("http://repo.example.com/certs")
    );
    assert!(oids::is(&d[1].access_method, oids::AD_TIME_STAMPING));
    assert_eq!(
        d[1].access_location,
        GeneralName::Uri("http://tsa.example.com/")
    );
    let f = c.tbs.extensions.find(oids::FRESHEST_CRL).unwrap();
    assert!(!f.critical);
    let Decoded::FreshestCrl(points) = f.decode(&P).unwrap() else {
        panic!("not decoded");
    };
    let pts: Vec<_> = points.iter().collect();
    assert_eq!(pts.len(), 1);
    let Some(DistributionPointName::FullName(names)) = pts[0].distribution_point else {
        panic!("fullName expected");
    };
    assert_eq!(
        names.iter().collect::<Vec<_>>(),
        [GeneralName::Uri("http://example.com/delta.crl")]
    );
    let text = oracle_text("ext_more.txt");
    assert!(text.contains("CA Repository - URI:http://repo.example.com/certs"));
    assert!(text.contains("AD Time Stamping - URI:http://tsa.example.com/"));
    assert!(text.contains("URI:http://example.com/delta.crl"));

    // Same ASN.1 types as authorityInfoAccess and cRLDistributionPoints: the same bytes decode to the same
    // values under either object identifier of the pair.
    let aia = seq(&[&seq(&[
        &oid(oids::AD_CA_ISSUERS),
        &ctx(6, false, b"http://x.example/a"),
    ])]);
    assert_eq!(
        dec(oids::SUBJECT_INFO_ACCESS, &aia, &P).unwrap(),
        Decoded::SubjectInfoAccess(AuthorityInfoAccess::decode(l(aia.clone()), &P).unwrap())
    );
    assert!(matches!(
        dec(oids::AUTHORITY_INFO_ACCESS, &aia, &P).unwrap(),
        Decoded::AuthorityInfoAccess(_)
    ));
    let dp = seq(&[&seq(&[&ctx(
        0,
        true,
        &ctx(0, true, &ctx(6, false, b"http://x.example/c.crl")),
    )])]);
    assert_eq!(
        dec(oids::FRESHEST_CRL, &dp, &P).unwrap(),
        Decoded::FreshestCrl(CrlDistributionPoints::decode(l(dp.clone()), &P).unwrap())
    );
    assert!(matches!(
        dec(oids::CRL_DISTRIBUTION_POINTS, &dp, &P).unwrap(),
        Decoded::CrlDistributionPoints(_)
    ));
    // The two types are not interchangeable: an access description list is not a distribution point list.
    assert!(dec(oids::FRESHEST_CRL, &aia, &P).is_err());
    assert!(dec(oids::SUBJECT_INFO_ACCESS, &dp, &P).is_err());
    // SIZE (1..MAX) under both identifiers, and a malformed element.
    for arcs in [oids::SUBJECT_INFO_ACCESS, oids::FRESHEST_CRL] {
        assert_eq!(
            dec(arcs, &seq(&[]), &P).map_err(kind),
            Err(Some(StructureKind::EmptySequence))
        );
        assert!(dec(arcs, &seq(&[&int(1)]), &P).is_err());
    }
    // An unknown access method is kept, not refused (RFC 5280 4.2.2.2 paragraph 17: more may be defined).
    let other = seq(&[&seq(&[&oid(&[1, 2, 3, 4]), &ctx(2, false, b"x.example")])]);
    let Decoded::SubjectInfoAccess(o) = dec(oids::SUBJECT_INFO_ACCESS, &other, &P).unwrap() else {
        panic!()
    };
    let o: Vec<_> = o.iter().collect();
    assert!(oids::is(&o[0].access_method, &[1, 2, 3, 4]));
    assert_eq!(o[0].access_location, GeneralName::DnsName("x.example"));
}

#[test]
fn private_key_usage_period_and_subject_directory_attributes() {
    // PrivateKeyUsagePeriod ::= SEQUENCE { notBefore [0] GeneralizedTime OPTIONAL, notAfter [1] GeneralizedTime
    // OPTIONAL }, implicit tags, at least one present (RFC 5280 A.2).
    let nb = ctx(0, false, b"20260101000000Z");
    let na = ctx(1, false, b"20261231235959Z");
    let k = |v: &[u8]| {
        PrivateKeyUsagePeriod::decode(v, &P)
            .map(|_| ())
            .map_err(kind)
    };
    let both = PrivateKeyUsagePeriod::decode(l(seq(&[&nb, &na])), &P).unwrap();
    assert_eq!(both.not_before.unwrap().unix, 1_767_225_600);
    assert_eq!(both.not_after.unwrap().unix, 1_798_761_599);
    assert_eq!(both.not_before.unwrap().content, b"20260101000000Z");
    assert_eq!(
        both.not_before.unwrap().kind,
        x509kit::TimeKind::Generalized
    );
    let only_nb = PrivateKeyUsagePeriod::decode(l(seq(&[&nb])), &P).unwrap();
    assert!(only_nb.not_after.is_none() && only_nb.not_before.is_some());
    let only_na = PrivateKeyUsagePeriod::decode(l(seq(&[&na])), &P).unwrap();
    assert!(only_na.not_before.is_none() && only_na.not_after.is_some());
    assert_eq!(
        dec(oids::PRIVATE_KEY_USAGE_PERIOD, &seq(&[&nb, &na]), &P).unwrap(),
        Decoded::PrivateKeyUsagePeriod(both)
    );
    // "either notBefore or notAfter MUST be present".
    assert_eq!(k(&seq(&[])), Err(Some(StructureKind::NothingPresent)));
    // Order, duplicates, tags.
    assert!(k(&seq(&[&na, &nb])).is_err());
    assert!(k(&seq(&[&nb, &nb])).is_err());
    assert!(k(&seq(&[&gen_time("20260101000000Z")])).is_err());
    assert!(k(&seq(&[&ctx(0, true, b"20260101000000Z")])).is_err());
    // The profile's GeneralizedTime: Zulu, seconds, no fraction (RFC 5280 4.1.2.5.2), and a real day.
    for bad in [
        &b"260101000000Z"[..],
        b"20260101000000.5Z",
        b"20260101000000+0100",
        b"202601010000Z",
        b"20261301000000Z",
        b"20260101250000Z",
        b"",
    ] {
        assert!(k(&seq(&[&ctx(0, false, bad)])).is_err(), "{bad:?}");
    }
    assert_eq!(
        k(&seq(&[&ctx(1, false, b"20260230000000Z")])),
        Err(Some(StructureKind::NotACalendarDate))
    );
    // notBefore after notAfter is not a structure error.
    let swapped = seq(&[
        &ctx(0, false, b"20270101000000Z"),
        &ctx(1, false, b"20260101000000Z"),
    ]);
    assert!(PrivateKeyUsagePeriod::decode(&swapped, &P).is_ok());
    // The real certificate (OpenSSL: `Not Before: Jan  1 00:00:00 2026 GMT, Not After: Dec 31 23:59:59 2026 GMT`).
    let c = read(ext_more()).unwrap();
    let Decoded::PrivateKeyUsagePeriod(p) = c
        .tbs
        .extensions
        .find(oids::PRIVATE_KEY_USAGE_PERIOD)
        .unwrap()
        .decode(&P)
        .unwrap()
    else {
        panic!("not decoded");
    };
    assert_eq!(p, both);
    assert!(
        oracle_text("ext_more.txt")
            .contains("Not Before: Jan  1 00:00:00 2026 GMT, Not After: Dec 31 23:59:59 2026 GMT")
    );

    // SubjectDirectoryAttributes ::= SEQUENCE SIZE (1..MAX) OF Attribute; Attribute ::= SEQUENCE { type,
    // values SET OF AttributeValue } with at least one value (RFC 5280 A.1, A.2).
    let a1 = seq(&[&oid(&[1, 2, 3, 77]), &set(&[&printable("Group")])]);
    let value = seq(&[&a1]);
    let sda = SubjectDirectoryAttributes::decode(&value, &P).unwrap();
    let attrs: Vec<_> = sda.iter().collect();
    assert_eq!(attrs.len(), 1);
    assert!(oids::is(&attrs[0].oid, &[1, 2, 3, 77]));
    let vals: Vec<_> = attrs[0].values().collect();
    assert_eq!(vals.len(), 1);
    assert_eq!(
        vals[0].typed_value().unwrap(),
        AttributeValue::Printable("Group")
    );
    assert_eq!(
        dec(oids::SUBJECT_DIRECTORY_ATTRIBUTES, &value, &P).unwrap(),
        Decoded::SubjectDirectoryAttributes(sda)
    );
    // Several attributes and values; the set in DER order (whole encodings ascending: tags 02, 0c, 13).
    let two = seq(&[
        &oid(&[1, 2, 3, 78]),
        &set(&[&int(5), &utf8("abc"), &printable("ab")]),
    ]);
    let multi = seq(&[&a1, &two]);
    let sda = SubjectDirectoryAttributes::decode(&multi, &P).unwrap();
    let attrs: Vec<_> = sda.iter().collect();
    assert_eq!(attrs.len(), 2);
    assert_eq!(attrs[1].values().count(), 3);
    assert_eq!(
        attrs[1].values().map(|a| a.value[0]).collect::<Vec<_>>(),
        [0x02, 0x0c, 0x13]
    );
    assert!(attrs[1].values().all(|a| oids::is(&a.oid, &[1, 2, 3, 78])));
    let sk = |v: &[u8]| {
        SubjectDirectoryAttributes::decode(v, &P)
            .map(|_| ())
            .map_err(kind)
    };
    // SIZE (1..MAX) of attributes and "at least one value is required".
    assert_eq!(sk(&seq(&[])), Err(Some(StructureKind::EmptySequence)));
    assert_eq!(
        sk(&seq(&[&seq(&[&oid(&[1, 2, 3, 77]), &set(&[])])])),
        Err(Some(StructureKind::EmptySequence))
    );
    // The values are a SET, the attribute a SEQUENCE of two components.
    assert_eq!(
        sk(&seq(&[&seq(&[
            &oid(&[1, 2, 3, 77]),
            &seq(&[&printable("x")])
        ])])),
        Err(Some(StructureKind::UnexpectedTag))
    );
    assert_eq!(
        sk(&seq(&[&seq(&[&oid(&[1, 2, 3, 77])])])),
        Err(Some(StructureKind::MissingField))
    );
    assert_eq!(
        sk(&seq(&[&seq(&[
            &oid(&[1, 2, 3, 77]),
            &set(&[&printable("x")]),
            &null()
        ])])),
        Err(Some(StructureKind::ExtraField))
    );
    assert!(sk(&seq(&[&int(1)])).is_err());
    // SET OF order (DER sorts the whole encodings): strict refuses, the existing flag accepts.
    let unordered = seq(&[&seq(&[
        &oid(&[1, 2, 3, 78]),
        &set(&[&utf8("abc"), &int(5)]),
    ])]);
    assert_eq!(sk(&unordered), Err(Some(StructureKind::SetOfOrder)));
    let lenient = Policy {
        accept_unordered_set_of: true,
        ..P
    };
    assert!(SubjectDirectoryAttributes::decode(&unordered, &lenient).is_ok());
    // The real certificate.
    let Decoded::SubjectDirectoryAttributes(s) = c
        .tbs
        .extensions
        .find(oids::SUBJECT_DIRECTORY_ATTRIBUTES)
        .unwrap()
        .decode(&P)
        .unwrap()
    else {
        panic!("not decoded");
    };
    assert_eq!(s.iter().count(), 1);
    assert!(oracle_text("ext_more.txt").contains("1.2.3.77:\n                    Group"));
}

#[test]
fn policy_qualifiers_cps_and_user_notice() {
    fn qual(id: &[u64], q: &[u8]) -> Vec<u8> {
        seq(&[&oid(id), q])
    }
    fn typed(id: &[u64], q: &[u8]) -> Result<Qualifier<'static>, Error> {
        // A one-policy certificatePolicies value carrying the qualifier, read back through the crate.
        let policies = l(seq(&[&seq(&[&oid(&[1, 2, 3, 4]), &seq(&[&qual(id, q)])])]));
        let cp = CertificatePolicies::decode(policies, &P).unwrap();
        let info = cp.iter().next().unwrap().qualifiers().next().unwrap();
        info.typed(&P)
    }
    let cps = |q: &[u8]| typed(oids::QT_CPS, q);
    let un = |q: &[u8]| typed(oids::QT_UNOTICE, q);
    let notice = |q: &[u8]| match un(q).unwrap() {
        Qualifier::UserNotice(n) => n,
        other => panic!("{other:?}"),
    };

    // CPSuri ::= IA5String.
    assert_eq!(
        cps(&ia5("http://example.com/cps")).unwrap(),
        Qualifier::CpsUri("http://example.com/cps")
    );
    assert!(cps(&utf8("http://example.com/cps")).is_err());
    assert!(cps(&tlv(0x16, &[0x68, 0xc3, 0xa9])).is_err());
    assert!(cps(&seq(&[&ia5("x")])).is_err());
    // Two elements where one qualifier belongs make the PolicyQualifierInfo itself malformed: the policies refuse it.
    assert!(
        CertificatePolicies::decode(
            &seq(&[&seq(&[
                &oid(&[1, 2, 3, 4]),
                &seq(&[&seq(&[&oid(oids::QT_CPS), &ia5("x"), &ia5("y")])])
            ])]),
            &P
        )
        .is_err()
    );

    // UserNotice ::= SEQUENCE { noticeRef OPTIONAL, explicitText OPTIONAL }.
    assert_eq!(
        notice(&seq(&[])),
        UserNotice {
            notice_ref: None,
            explicit_text: None
        }
    );
    // Each DisplayText alternative (RFC 5280 A.2; RFC 6818 3 prefers UTF8String and a reader keeps all four).
    let bmp = |s: &str| {
        let units: Vec<u8> = s.encode_utf16().flat_map(u16::to_be_bytes).collect();
        tlv(0x1e, &units)
    };
    assert_eq!(
        notice(&seq(&[&utf8("h\u{e9}llo")])).explicit_text,
        Some(DisplayText::Utf8("h\u{e9}llo"))
    );
    assert_eq!(
        notice(&seq(&[&ia5("hello")])).explicit_text,
        Some(DisplayText::Ia5("hello"))
    );
    assert_eq!(
        notice(&seq(&[&tlv(0x1a, b"hello")])).explicit_text,
        Some(DisplayText::Visible("hello"))
    );
    let b = notice(&seq(&[&bmp("hi\u{4f60}")]));
    assert_eq!(
        b.explicit_text,
        Some(DisplayText::Bmp(&[0, b'h', 0, b'i', 0x4f, 0x60]))
    );
    assert_eq!(b.explicit_text.unwrap().char_count(), 3);
    assert_eq!(
        notice(&seq(&[&utf8("h\u{e9}llo")]))
            .explicit_text
            .unwrap()
            .char_count(),
        5
    );
    // SIZE (1..200): empty refused for every alternative; 200 fits; 201 is kept and reported.
    for empty in [
        tlv(0x0c, b""),
        tlv(0x16, b""),
        tlv(0x1a, b""),
        tlv(0x1e, b""),
    ] {
        assert!(un(&seq(&[&empty])).is_err(), "{empty:?}");
    }
    let t200 = notice(&seq(&[&utf8(&"a".repeat(200))]))
        .explicit_text
        .unwrap();
    assert!(t200.within_size_limit());
    let t201 = notice(&seq(&[&utf8(&"a".repeat(201))]))
        .explicit_text
        .unwrap();
    assert_eq!(t201.char_count(), 201);
    assert!(!t201.within_size_limit());
    // 200 characters of two octets each is within the limit for UTF8String (characters, not octets).
    assert!(
        notice(&seq(&[&utf8(&"\u{e9}".repeat(200))]))
            .explicit_text
            .unwrap()
            .within_size_limit()
    );
    // Alphabets: the checks of the type, and only the four alternatives.
    assert!(un(&seq(&[&tlv(0x0c, &[0xff, 0xfe])])).is_err());
    assert!(un(&seq(&[&tlv(0x16, &[0x80])])).is_err());
    assert!(un(&seq(&[&tlv(0x1a, &[0x07])])).is_err());
    assert!(un(&seq(&[&tlv(0x1e, &[0, b'a', 0])])).is_err());
    assert!(un(&seq(&[&tlv(0x1e, &[0xd8, 0x00, 0xdc, 0x00])])).is_err());
    assert!(un(&seq(&[&printable("x")])).is_err());
    assert!(un(&seq(&[&tlv(0x14, b"x")])).is_err());
    // noticeRef: an organization and a possibly empty list of INTEGERs.
    let nref = seq(&[
        &utf8("Org Name"),
        &seq(&[&int(1), &int(2), &int(300), &int(-1)]),
    ]);
    let both = notice(&seq(&[&nref, &utf8("visible notice")]));
    let r = both.notice_ref.unwrap();
    assert_eq!(r.organization, DisplayText::Utf8("Org Name"));
    assert_eq!(
        r.notice_numbers().collect::<Vec<_>>(),
        [&[1u8][..], &[2], &[1, 0x2c], &[0xff]]
    );
    assert_eq!(
        both.explicit_text,
        Some(DisplayText::Utf8("visible notice"))
    );
    let only_ref = notice(&seq(&[&seq(&[&ia5("O"), &seq(&[])])]));
    assert_eq!(only_ref.notice_ref.unwrap().notice_numbers().count(), 0);
    assert!(only_ref.explicit_text.is_none());
    // Order and shape: explicitText before noticeRef, a third component, a missing organization, a non-INTEGER
    // number, a non-minimal number, an empty organization.
    assert!(un(&seq(&[&utf8("x"), &nref])).is_err());
    assert!(un(&seq(&[&nref, &utf8("x"), &utf8("y")])).is_err());
    assert!(un(&seq(&[&seq(&[&seq(&[&int(1)])])])).is_err());
    assert!(un(&seq(&[&seq(&[&utf8("o"), &seq(&[&utf8("1")])])])).is_err());
    assert!(un(&seq(&[&seq(&[&utf8("o"), &seq(&[&tlv(0x02, &[0, 5])])])])).is_err());
    assert!(un(&seq(&[&seq(&[&utf8(""), &seq(&[])])])).is_err());
    assert!(un(&seq(&[&seq(&[&utf8("o")])])).is_err());
    // A third component in noticeRef, and a tab in an IA5String (in its alphabet, though not in VisibleString's).
    assert!(un(&seq(&[&seq(&[&utf8("o"), &seq(&[]), &null()])])).is_err());
    assert_eq!(
        notice(&seq(&[&ia5("a	b")])).explicit_text,
        Some(DisplayText::Ia5("a	b"))
    );
    assert!(un(&utf8("x")).is_err());
    // Another qualifier identifier is not typed and stays raw.
    let other = l(seq(&[&seq(&[
        &oid(&[1, 2, 3, 4]),
        &seq(&[&qual(&[1, 2, 3, 99], &octets(b"zz"))]),
    ])]));
    let info = CertificatePolicies::decode(other, &P)
        .unwrap()
        .iter()
        .next()
        .unwrap()
        .qualifiers()
        .next()
        .unwrap();
    assert_eq!(info.typed(&P).unwrap(), Qualifier::Unknown);
    assert_eq!(info.qualifier, octets(b"zz").as_slice());

    // Real certificates. OpenSSL 3.5.6: ec_full has `CPS: http://example.com/cps` and `Explicit Text: hello
    // notice`; ext_more adds the organization and numbers.
    let c = read(ec_full()).unwrap();
    let Decoded::CertificatePolicies(cp) = c
        .tbs
        .extensions
        .find(oids::CERTIFICATE_POLICIES)
        .unwrap()
        .decode(&P)
        .unwrap()
    else {
        panic!()
    };
    let policies: Vec<_> = cp.iter().collect();
    let quals: Vec<_> = policies[1].qualifiers().collect();
    assert_eq!(quals.len(), 2);
    assert_eq!(
        quals[0].typed(&P).unwrap(),
        Qualifier::CpsUri("http://example.com/cps")
    );
    let Qualifier::UserNotice(n) = quals[1].typed(&P).unwrap() else {
        panic!()
    };
    assert!(n.notice_ref.is_none());
    let text = n.explicit_text.unwrap();
    assert!(
        matches!(text, DisplayText::Visible("hello notice")),
        "{text:?}"
    );
    let c = read(ext_more()).unwrap();
    let Decoded::CertificatePolicies(cp) = c
        .tbs
        .extensions
        .find(oids::CERTIFICATE_POLICIES)
        .unwrap()
        .decode(&P)
        .unwrap()
    else {
        panic!()
    };
    let quals: Vec<_> = cp.iter().next().unwrap().qualifiers().collect();
    assert_eq!(
        quals[0].typed(&P).unwrap(),
        Qualifier::CpsUri("http://example.com/cps2")
    );
    let Qualifier::UserNotice(n) = quals[1].typed(&P).unwrap() else {
        panic!()
    };
    let r = n.notice_ref.unwrap();
    // OpenSSL 3.5.6 writes VisibleString for both (RFC 6818 3: acceptable, less preferred than UTF8String).
    assert_eq!(r.organization, DisplayText::Visible("Org Name"));
    assert_eq!(
        r.notice_numbers().collect::<Vec<_>>(),
        [&[1u8][..], &[2], &[1, 0x2c]]
    );
    assert_eq!(
        n.explicit_text,
        Some(DisplayText::Visible("visible notice"))
    );
    let text = oracle_text("ext_more.txt");
    assert!(text.contains("Organization: Org Name"));
    assert!(text.contains("Numbers: 1, 2, 300"));
    assert!(text.contains("Explicit Text: visible notice"));
}

#[test]
fn internationalized_names_rfc_9549_and_9598() {
    // RFC 9598 Appendix B: the DER of an otherName holding an SmtpUTF8Mailbox (the hexadecimal block of the RFC,
    // 45 octets).
    let encoding = hex(
        "a02b0608 2b060105 05070809 a01f0c1d e58cbbe7 949f4078 6e2d2d70
         73733235 632e6578 616d706c 652e636f 6d",
    );
    assert_eq!(encoding.len(), 45);
    let name = GeneralName::decode(&encoding, &P).unwrap();
    let GeneralName::OtherName { type_id, value } = name else {
        panic!("{name:?}");
    };
    assert!(oids::is(&type_id, &[1, 3, 6, 1, 5, 5, 7, 8, 9]));
    assert!(oids::is(&type_id, oids::ID_ON_SMTP_UTF8_MAILBOX));
    assert_eq!(oids::name(&type_id), Some("id-on-SmtpUTF8Mailbox"));
    assert_eq!(value.len(), 31);
    // e5 8c bb = U+533B and e7 94 9f = U+751F: the RFC's text spells them "u+533Bu+751F".
    let want = "\u{533b}\u{751f}@xn--pss25c.example.com";
    assert_eq!(smtp_utf8_mailbox(value, &P).unwrap(), want);
    assert_eq!(name.smtp_utf8_mailbox(&P), Some(Ok(want)));
    // The domain is in A-label form and the helper finds it.
    let domain = want.rsplit('@').next().unwrap();
    assert_eq!(a_labels(domain).collect::<Vec<_>>(), ["xn--pss25c"]);

    // Other names are not SmtpUTF8Mailbox.
    assert_eq!(
        GeneralName::Rfc822Name("a@example.com").smtp_utf8_mailbox(&P),
        None
    );
    let other = ctx(
        0,
        true,
        &cat(&[&oid(&[1, 2, 3, 4]), &ctx(0, true, &utf8("x@y.example"))]),
    );
    let other = GeneralName::decode(&other, &P).unwrap();
    assert!(matches!(other, GeneralName::OtherName { .. }));
    assert_eq!(other.smtp_utf8_mailbox(&P), None);

    // UTF8String (SIZE (1..MAX)), no byte order mark (RFC 9598 3 paragraph 6).
    let m = |v: &[u8]| smtp_utf8_mailbox(v, &P).map(str::to_owned);
    assert_eq!(
        m(&utf8("\u{533b}@example.com")).unwrap(),
        "\u{533b}@example.com"
    );
    assert!(m(&utf8("")).is_err());
    assert!(m(&tlv(0x0c, &[0xef, 0xbb, 0xbf, b'a', b'@', b'b'])).is_err());
    assert!(m(&tlv(0x0c, &[0xe5, 0x8c])).is_err());
    assert!(m(&tlv(0x0c, &[0xc0, 0x80])).is_err());
    assert!(m(&printable("a@b.example")).is_err());
    assert!(m(&ia5("a@b.example")).is_err());
    assert!(m(&cat(&[&utf8("a@b"), &utf8("c")])).is_err());
    assert!(m(&[]).is_err());
    // The same refusals reached through a name.
    let bad_encoding = l(ctx(
        0,
        true,
        &cat(&[
            &oid(oids::ID_ON_SMTP_UTF8_MAILBOX),
            &ctx(0, true, &utf8("")),
        ]),
    ));
    let bad = GeneralName::decode(bad_encoding, &P).unwrap();
    assert!(bad.smtp_utf8_mailbox(&P).unwrap().is_err());

    // The real certificate (OpenSSL 3.5.6 prints `othername: SmtpUTF8Mailbox:...`): the SAN holds the otherName,
    // a dNSName in A-label form and an rfc822Name.
    let c = read(ext_more()).unwrap();
    let Decoded::SubjectAltName(san) = c
        .tbs
        .extensions
        .find(oids::SUBJECT_ALT_NAME)
        .unwrap()
        .decode(&P)
        .unwrap()
    else {
        panic!()
    };
    let names: Vec<_> = san.iter().collect();
    assert_eq!(names.len(), 3);
    assert_eq!(
        names[0].smtp_utf8_mailbox(&P),
        Some(Ok("u+533Bu+751F@xn--pss25c.example.com"))
    );
    assert_eq!(names[1], GeneralName::DnsName("xn--pss25c.example.com"));
    assert_eq!(names[2], GeneralName::Rfc822Name("plain@example.com"));
    assert_eq!(names[1].smtp_utf8_mailbox(&P), None);
    assert!(oracle_text("ext_more.txt").contains(
        "othername: SmtpUTF8Mailbox:u+533Bu+751F@xn--pss25c.example.com, DNS:xn--pss25c.example.com"
    ));

    // RFC 9549 2.3: IDNs are A-labels in an IA5String dNSName; U-labels cannot be there at all.
    assert!(GeneralName::decode(&ctx(2, false, "b\u{fc}cher.example".as_bytes()), &P).is_err());
    assert_eq!(
        GeneralName::decode(&ctx(2, false, b"xn--bcher-kva.example"), &P).unwrap(),
        GeneralName::DnsName("xn--bcher-kva.example")
    );
    assert_eq!(
        a_labels("XN--a.b.Xn--c.xn-.xn--").collect::<Vec<_>>(),
        ["XN--a", "Xn--c", "xn--"]
    );
    assert_eq!(a_labels("").count(), 0);
    assert_eq!(a_labels("example.com").count(), 0);
    assert_eq!(
        a_labels("\u{e9}\u{e9}.xn--x").collect::<Vec<_>>(),
        ["xn--x"]
    );
}

/// The test writer's certificate with a zero-length signature BIT STRING (RFC 9925 3.1) in place of its eight
/// octets: the `tbsCertificate` of `cert.build()` kept, the outer algorithm and signature replaced.
fn unsigned_certificate(cert: &Cert) -> Vec<u8> {
    let built = cert.build();
    let header = if built[1] & 0x80 == 0 {
        2
    } else {
        2 + usize::from(built[1] & 0x7f)
    };
    let body = &built[header..];
    let tbs_len = match body[1] {
        n if n < 0x80 => 2 + usize::from(n),
        0x81 => 3 + usize::from(body[2]),
        0x82 => 4 + ((usize::from(body[2]) << 8) | usize::from(body[3])),
        _ => panic!("long"),
    };
    let outer = cert.outer_sig.clone().unwrap_or_else(|| cert.sig.clone());
    seq(&[&body[..tbs_len], &outer, &bits(0, &[])])
}

#[test]
fn no_rev_avail_and_unsigned_algorithm() {
    // RFC 9608 2: syntax NULL, "'0500'H is the DER encoding", { id-ce 56 }.
    assert!(oids::is(&oid_value(&[2, 5, 29, 56]), oids::NO_REV_AVAIL));
    assert_eq!(
        oids::name(&oid_value(&[2, 5, 29, 56])),
        Some("id-ce-noRevAvail")
    );
    assert_eq!(NoRevAvail::decode(&hex("05 00"), &P).unwrap(), NoRevAvail);
    assert_eq!(
        dec(&[2, 5, 29, 56], &hex("05 00"), &P).unwrap(),
        Decoded::NoRevAvail(NoRevAvail)
    );
    let k = |v: &[u8]| NoRevAvail::decode(v, &P).map_err(kind);
    assert!(k(&[]).is_err());
    assert!(k(&hex("05 01 00")).is_err());
    assert!(k(&hex("05 00 00")).is_err());
    assert!(k(&hex("05")).is_err());
    assert_eq!(k(&hex("04 00")), Err(Some(StructureKind::UnexpectedTag)));
    assert_eq!(k(&hex("30 00")), Err(Some(StructureKind::UnexpectedTag)));
    assert_eq!(k(&hex("01 01 ff")), Err(Some(StructureKind::UnexpectedTag)));
    assert!(k(&hex("25 00")).is_err());
    assert!(k(&hex("85 00")).is_err());
    // The real certificate: `X509v3 No Revocation Available: NULL`, not critical.
    let c = read(ext_more()).unwrap();
    let e = c.tbs.extensions.find(oids::NO_REV_AVAIL).unwrap();
    assert!(e.is_no_rev_avail());
    assert!(!e.critical);
    assert_eq!(e.value, [5, 0]);
    assert_eq!(e.decode(&P).unwrap(), Decoded::NoRevAvail(NoRevAvail));
    assert!(oracle_text("ext_more.txt").contains("X509v3 No Revocation Available:"));
    let other = c.tbs.extensions.find(oids::BASIC_CONSTRAINTS).unwrap();
    assert!(!other.is_no_rev_avail());

    // RFC 9925 3.1 and A: id-alg-unsigned { 1 3 6 1 5 5 7 6 36 }, parameters absent; id-rdna-unsigned
    // { 1 3 6 1 5 5 7 25 1 }.
    let unsigned = oid_value(&[1, 3, 6, 1, 5, 5, 7, 6, 36]);
    assert!(oids::is(&unsigned, oids::ID_ALG_UNSIGNED));
    assert_eq!(oids::name(&unsigned), Some("id-alg-unsigned"));
    assert_eq!(
        oids::name(&oid_value(&[1, 3, 6, 1, 5, 5, 7, 25, 1])),
        Some("id-rdna-unsigned")
    );
    // An unsigned certificate as RFC 9925 3 builds it: both algorithm fields id-alg-unsigned without
    // parameters, a zero-length signature BIT STRING, and the placeholder issuer of 3.2 (one RDN, one attribute
    // of type id-rdna-unsigned with a zero-length UTF8String), whose RFC 4514 text the RFC gives as
    // `1.3.6.1.5.5.7.25.1=#0C00`.
    let cert = Cert {
        sig: alg(oids::ID_ALG_UNSIGNED, None),
        issuer: name(&[rdn(&[atv(oids::ID_RDNA_UNSIGNED, &utf8(""))])]),
        ..Cert::default()
    };
    let der = unsigned_certificate(&cert);
    let c = read(&der).unwrap();
    assert!(c.signature_algorithm.is_unsigned());
    assert!(c.tbs.signature.is_unsigned());
    assert_eq!(c.signature_algorithm.name(), Some("id-alg-unsigned"));
    assert_eq!(c.signature_value.data().len(), 0);
    assert_eq!(
        Rfc4514(c.tbs.issuer).to_string(),
        "1.3.6.1.5.5.7.25.1=#0C00"
    );
    // A signed certificate is not the placeholder; nor is the identifier with a NULL parameter, which the
    // RFC says MUST be omitted.
    let signed = read(ec_full()).unwrap();
    assert!(!signed.signature_algorithm.is_unsigned());
    let with_null = Cert {
        sig: alg(oids::ID_ALG_UNSIGNED, Some(&null())),
        ..Cert::default()
    }
    .build();
    let wn = read(&with_null).unwrap();
    assert!(!wn.signature_algorithm.is_unsigned());
    assert_eq!(wn.signature_algorithm.name(), Some("id-alg-unsigned"));
}
