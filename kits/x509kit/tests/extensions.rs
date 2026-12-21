//! Typed extension decoders (RFC 5280 4.2.1, A.2): the OpenSSL fixture, the RFC 5280 C.1 extensions, and
//! synthetic values broken one rule at a time.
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

use common::*;
use x509kit::extvals::{
    AuthorityInfoAccess, AuthorityKeyIdentifier, BasicConstraints, CertificatePolicies,
    CrlDistributionPoints, DistributionPointName, ExtendedKeyUsage, KeyUsage, KeyUsageBit,
    NameConstraints,
};
use x509kit::{
    Decoded, Error, Extension, GeneralName, GeneralNames, Policy, StructureKind, oids, read,
};

const P: Policy = Policy::STRICT;

fn kind(err: Error) -> Option<StructureKind> {
    match err {
        Error::Structure(s) => Some(s.kind),
        Error::Der(_) => None,
    }
}

/// The decoded extension with these arcs in a certificate, by value of `f`.
fn decoded_of(der: &[u8], arcs: &[u64]) -> (bool, Result<Decoded<'static>, Error>) {
    // The test owns the bytes for the program's life: leak them so the decoded view can be returned.
    let der: &'static [u8] = Box::leak(der.to_vec().into_boxed_slice());
    let c = read(der).unwrap();
    let ext = c.tbs.extensions.find(arcs).expect("extension present");
    (ext.critical, ext.decode(&P))
}

fn ec_full() -> Vec<u8> {
    fixture("ec_full.der")
}

#[test]
fn basic_constraints_key_usage_and_extended_key_usage_from_the_openssl_fixture() {
    let der = ec_full();
    let (critical, d) = decoded_of(&der, oids::BASIC_CONSTRAINTS);
    assert!(critical);
    assert_eq!(
        d.unwrap(),
        Decoded::BasicConstraints(BasicConstraints {
            ca: true,
            path_len_constraint: Some(2)
        })
    );
    let (critical, d) = decoded_of(&der, oids::KEY_USAGE);
    assert!(critical);
    let Decoded::KeyUsage(ku) = d.unwrap() else {
        panic!()
    };
    use KeyUsageBit::*;
    for (bit, set) in [
        (DigitalSignature, true),
        (NonRepudiation, false),
        (KeyEncipherment, false),
        (DataEncipherment, false),
        (KeyAgreement, false),
        (KeyCertSign, true),
        (CrlSign, true),
        (EncipherOnly, false),
        (DecipherOnly, false),
    ] {
        assert_eq!(ku.has(bit), set, "{bit:?}");
    }
    let (critical, d) = decoded_of(&der, oids::EXT_KEY_USAGE);
    assert!(!critical);
    let Decoded::ExtendedKeyUsage(eku) = d.unwrap() else {
        panic!()
    };
    let list: Vec<_> = eku.iter().collect();
    assert_eq!(list.len(), 3);
    assert!(oids::is(&list[0], oids::KP_SERVER_AUTH));
    assert!(oids::is(&list[1], oids::KP_CLIENT_AUTH));
    assert!(oids::is(&list[2], &[1, 2, 3, 4]));
    assert_eq!((&eku).into_iter().count(), 3);
}

#[test]
fn subject_alternative_name_has_every_general_name_alternative() {
    let der = ec_full();
    let (_, d) = decoded_of(&der, oids::SUBJECT_ALT_NAME);
    let Decoded::SubjectAltName(san) = d.unwrap() else {
        panic!()
    };
    let names: Vec<_> = san.iter().collect();
    assert_eq!(names.len(), 8);
    assert_eq!(names[0], GeneralName::DnsName("example.com"));
    assert_eq!(names[1], GeneralName::Rfc822Name("a@example.com"));
    assert_eq!(names[2], GeneralName::IpAddress(&[192, 0, 2, 1]));
    let v6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    assert_eq!(names[3], GeneralName::IpAddress(&v6));
    assert_eq!(names[4], GeneralName::Uri("https://example.com/x"));
    let GeneralName::DirectoryName(dir) = names[5] else {
        panic!("{:?}", names[5])
    };
    assert_eq!(
        x509kit::display::Rfc4514(dir).to_string(),
        "O=Dir Org,CN=Dir Name"
    );
    let GeneralName::RegisteredId(rid) = names[6] else {
        panic!()
    };
    assert!(oids::is(&rid, &[1, 2, 3, 5]));
    let GeneralName::OtherName { type_id, value } = names[7] else {
        panic!()
    };
    assert!(oids::is(&type_id, &[1, 2, 3, 6]));
    assert_eq!(value, utf8("hello").as_slice());
    // OpenSSL's text for the same extension (tests/data/ec_full.txt).
    let text = String::from_utf8(fixture("ec_full.txt")).unwrap();
    assert!(text.contains("DNS:example.com, email:a@example.com, IP Address:192.0.2.1"));
}

#[test]
fn key_identifiers_and_authority_key_identifier_from_the_openssl_fixture() {
    let der = ec_full();
    let ski = [
        0x78, 0x4F, 0xD1, 0x1C, 0xBE, 0xC9, 0x7A, 0x3B, 0x0E, 0xAD, 0x70, 0x59, 0x65, 0x06, 0x9F,
        0xA4, 0x21, 0xB7, 0xB0, 0xA0,
    ];
    let (critical, d) = decoded_of(&der, oids::SUBJECT_KEY_IDENTIFIER);
    assert!(!critical);
    assert_eq!(d.unwrap(), Decoded::SubjectKeyIdentifier(&ski));
    let (_, d) = decoded_of(&der, oids::AUTHORITY_KEY_IDENTIFIER);
    let Decoded::AuthorityKeyIdentifier(aki) = d.unwrap() else {
        panic!()
    };
    assert_eq!(aki.key_identifier, Some(&ski[..]));
    assert_eq!(aki.authority_cert_serial_number, Some(&[0x12, 0x34][..]));
    let issuer: Vec<_> = aki.authority_cert_issuer.unwrap().iter().collect();
    assert_eq!(issuer.len(), 1);
    let GeneralName::DirectoryName(n) = issuer[0] else {
        panic!()
    };
    assert_eq!(
        x509kit::display::Rfc4514(n).to_string(),
        "CN=Full Test,OU=Unit,O=Example Org,C=US"
    );
}

#[test]
fn name_constraints_policies_crldp_and_aia_structure_from_the_openssl_fixture() {
    let der = ec_full();
    let (critical, d) = decoded_of(&der, oids::NAME_CONSTRAINTS);
    assert!(critical);
    let Decoded::NameConstraints(nc) = d.unwrap() else {
        panic!()
    };
    let permitted: Vec<_> = nc.permitted.unwrap().iter().collect();
    assert_eq!(permitted.len(), 2);
    assert_eq!(permitted[0].base, GeneralName::DnsName(".example.com"));
    assert_eq!(permitted[1].base, GeneralName::Rfc822Name(".example.com"));
    assert_eq!((permitted[0].minimum, permitted[0].maximum), (0, None));
    let excluded: Vec<_> = nc.excluded.unwrap().iter().collect();
    assert_eq!(excluded.len(), 1);
    assert_eq!(
        excluded[0].base,
        GeneralName::IpAddress(&[10, 0, 0, 0, 255, 0, 0, 0])
    );

    let (_, d) = decoded_of(&der, oids::CERTIFICATE_POLICIES);
    let Decoded::CertificatePolicies(cp) = d.unwrap() else {
        panic!()
    };
    let policies: Vec<_> = cp.iter().collect();
    assert_eq!(policies.len(), 2);
    assert!(oids::is(&policies[0].policy_identifier, &[1, 2, 3, 4]));
    assert_eq!(policies[0].qualifiers().count(), 0);
    let quals: Vec<_> = policies[1].qualifiers().collect();
    assert_eq!(quals.len(), 2);
    assert!(oids::is(&quals[0].id, oids::QT_CPS));
    assert_eq!(quals[0].qualifier, ia5("http://example.com/cps").as_slice());
    assert!(oids::is(&quals[1].id, oids::QT_UNOTICE));
    assert_eq!(
        quals[1].qualifier[0], 0x30,
        "the qualifier is kept as its encoding"
    );

    let (_, d) = decoded_of(&der, oids::CRL_DISTRIBUTION_POINTS);
    let Decoded::CrlDistributionPoints(dp) = d.unwrap() else {
        panic!()
    };
    let points: Vec<_> = dp.iter().collect();
    assert_eq!(points.len(), 1);
    let Some(DistributionPointName::FullName(full)) = points[0].distribution_point else {
        panic!()
    };
    assert_eq!(
        full.iter().collect::<Vec<_>>(),
        vec![GeneralName::Uri("http://example.com/a.crl")]
    );
    assert!(points[0].reasons.is_none() && points[0].crl_issuer.is_none());

    let (_, d) = decoded_of(&der, oids::AUTHORITY_INFO_ACCESS);
    let Decoded::AuthorityInfoAccess(aia) = d.unwrap() else {
        panic!()
    };
    let access: Vec<_> = aia.iter().collect();
    assert_eq!(access.len(), 2);
    assert!(oids::is(&access[0].access_method, oids::AD_OCSP));
    assert_eq!(
        access[0].access_location,
        GeneralName::Uri("http://ocsp.example.com")
    );
    assert!(oids::is(&access[1].access_method, oids::AD_CA_ISSUERS));
    assert_eq!(
        access[1].access_location,
        GeneralName::Uri("http://example.com/ca.der")
    );
}

#[test]
fn unknown_and_not_yet_decoded_extensions_stay_raw() {
    let der = ec_full();
    let c = read(&der).unwrap();
    let unknown = c.tbs.extensions.find(&[1, 2, 3, 99]).unwrap();
    assert!(!unknown.critical);
    assert_eq!(unknown.value, utf8("hi").as_slice());
    assert_eq!(unknown.decode(&P).unwrap(), Decoded::Raw);
    let critical = c.tbs.extensions.find(&[1, 2, 3, 98]).unwrap();
    assert!(critical.critical);
    assert_eq!(critical.value, null().as_slice());
    // Policy mappings, constraints and inhibitAnyPolicy were raw until `tests/ext_more.rs`; they decode now.
    for arcs in [
        oids::POLICY_MAPPINGS,
        oids::POLICY_CONSTRAINTS,
        oids::INHIBIT_ANY_POLICY,
    ] {
        let e = c.tbs.extensions.find(arcs).unwrap();
        assert_ne!(e.decode(&P).unwrap(), Decoded::Raw);
    }
    // A defined extension this crate does not decode (a CRL extension, cRLNumber) stays raw, not an error.
    let (crl_oid, crl_value) = (oid_contents(oids::CRL_NUMBER), int(7));
    let crl_number = x509kit::ParsedExtension {
        oid: x509kit::ObjectIdentifier::decode(&crl_oid, berkit::Mode::Der).unwrap(),
        critical: false,
        value: &crl_value,
    };
    assert_eq!(crl_number.decode(&P).unwrap(), Decoded::Raw);
    // Every extension of the fixture is parsed and decodes without error.
    for e in &c.tbs.extensions {
        let Extension::Parsed(p) = e else { panic!() };
        p.decode(&P).unwrap();
    }
}

#[test]
fn rfc_5280_c1_extensions_decode() {
    let der = fixture("rfc5280_c1.der");
    let c = read(&der).unwrap();
    let ski = c.tbs.extensions.find(oids::SUBJECT_KEY_IDENTIFIER).unwrap();
    let want = hex("0868AF8533C8394A7AF882938E706A4A20842C32");
    assert_eq!(
        ski.decode(&P).unwrap(),
        Decoded::SubjectKeyIdentifier(&want)
    );
    let ku = c.tbs.extensions.find(oids::KEY_USAGE).unwrap();
    assert!(ku.critical);
    let Decoded::KeyUsage(k) = ku.decode(&P).unwrap() else {
        panic!()
    };
    assert!(k.has(KeyUsageBit::KeyCertSign) && k.has(KeyUsageBit::CrlSign));
    assert!(!k.has(KeyUsageBit::DigitalSignature));
    let bc = c.tbs.extensions.find(oids::BASIC_CONSTRAINTS).unwrap();
    assert_eq!(
        bc.decode(&P).unwrap(),
        Decoded::BasicConstraints(BasicConstraints {
            ca: true,
            path_len_constraint: None
        })
    );
}

#[test]
fn basic_constraints_default_rule_and_range() {
    let ok = |v: &[u8]| BasicConstraints::decode(v, &P);
    assert_eq!(
        ok(&seq(&[])).unwrap(),
        BasicConstraints {
            ca: false,
            path_len_constraint: None
        }
    );
    assert_eq!(
        ok(&seq(&[&boolean(true), &int(0)])).unwrap(),
        BasicConstraints {
            ca: true,
            path_len_constraint: Some(0)
        }
    );
    // pathLenConstraint without cA decodes (the profile forbids it; this crate does not enforce the profile).
    assert_eq!(
        ok(&seq(&[&int(3)])).unwrap(),
        BasicConstraints {
            ca: false,
            path_len_constraint: Some(3)
        }
    );
    // An encoded FALSE is the default (X.690 11.5); a negative length is outside 0..MAX; extras are refused.
    assert_eq!(
        kind(ok(&seq(&[&boolean(false)])).unwrap_err()),
        Some(StructureKind::DefaultEncoded)
    );
    assert_eq!(
        kind(ok(&seq(&[&boolean(true), &int(-1)])).unwrap_err()),
        Some(StructureKind::IntegerRange)
    );
    assert_eq!(
        kind(ok(&seq(&[&boolean(true), &int(1), &int(2)])).unwrap_err()),
        Some(StructureKind::ExtraField)
    );
    assert_eq!(
        kind(ok(&seq(&[&utf8("x")])).unwrap_err()),
        Some(StructureKind::UnexpectedTag)
    );
    assert_eq!(
        kind(ok(&null()).unwrap_err()),
        Some(StructureKind::UnexpectedTag)
    );
    // BOOLEAN contents other than 00 and FF are refused by DER.
    assert!(ok(&seq(&[&tlv(1, &[1])])).is_err());
}

#[test]
fn key_usage_is_a_named_bit_list_with_a_bit_set() {
    let ku = |unused: u8, data: &[u8]| KeyUsage::decode(l(bits(unused, data)), &P);
    assert!(ku(7, &[0x80]).unwrap().has(KeyUsageBit::DigitalSignature));
    // Nine bits: decipherOnly is bit 8, the high bit of the second octet.
    let nine = ku(7, &[0x00, 0x80]).unwrap();
    assert!(nine.has(KeyUsageBit::DecipherOnly) && !nine.has(KeyUsageBit::DigitalSignature));
    assert_eq!(nine.bits().bit_len(), 9);
    // `03 01 00`: no bit set (RFC 5280 4.2.1.3: at least one bit MUST be set).
    assert_eq!(
        kind(ku(0, &[]).unwrap_err()),
        Some(StructureKind::KeyUsageEmpty)
    );
    // A trailing zero bit is not DER for a named bit list (X.690 11.2.2); padding bits must be zero.
    assert!(matches!(ku(6, &[0x80]), Err(Error::Der(_))));
    assert!(matches!(ku(0, &[0x81, 0x00]), Err(Error::Der(_))));
    assert!(matches!(ku(7, &[0x81]), Err(Error::Der(_))));
    assert_eq!(
        kind(KeyUsage::decode(&octets(&[0x80]), &P).unwrap_err()),
        Some(StructureKind::UnexpectedTag)
    );
}

#[test]
fn extended_key_usage_is_a_non_empty_list_of_object_identifiers() {
    assert_eq!(
        kind(ExtendedKeyUsage::decode(&seq(&[]), &P).unwrap_err()),
        Some(StructureKind::EmptySequence)
    );
    assert_eq!(
        kind(ExtendedKeyUsage::decode(&seq(&[&utf8("x")]), &P).unwrap_err()),
        Some(StructureKind::UnexpectedTag)
    );
    let eku = ExtendedKeyUsage::decode(l(seq(&[&oid(oids::ANY_EXTENDED_KEY_USAGE)])), &P).unwrap();
    assert!(oids::is(
        &eku.iter().next().unwrap(),
        oids::ANY_EXTENDED_KEY_USAGE
    ));
}

fn san(names: &[Vec<u8>]) -> Result<Vec<String>, Error> {
    let refs: Vec<&[u8]> = names.iter().map(Vec::as_slice).collect();
    let value = seq(&refs);
    let g = GeneralNames::decode(&value, &P)?;
    Ok(g.iter().map(|n| format!("{n:?}")).collect())
}

#[test]
fn general_names_check_tags_forms_lengths_and_alphabets() {
    assert_eq!(
        kind(san(&[]).unwrap_err()),
        Some(StructureKind::EmptySequence)
    );
    // dNSName, rfc822Name and URI are primitive IA5Strings: 7-bit only, and not constructed.
    assert!(san(&[ctx(2, false, b"a.example")]).is_ok());
    assert!(matches!(san(&[ctx(2, false, &[0x80])]), Err(Error::Der(_))));
    assert_eq!(
        kind(san(&[ctx(2, true, &utf8("a"))]).unwrap_err()),
        Some(StructureKind::UnexpectedTag)
    );
    assert_eq!(
        kind(san(&[ctx(1, true, &utf8("a"))]).unwrap_err()),
        Some(StructureKind::UnexpectedTag)
    );
    // iPAddress is 4 or 16 octets in a name.
    for n in [4usize, 16] {
        assert!(san(&[ctx(7, false, &vec![1; n])]).is_ok());
    }
    for n in [0usize, 3, 5, 8, 15, 17, 32] {
        assert_eq!(
            kind(san(&[ctx(7, false, &vec![1; n])]).unwrap_err()),
            Some(StructureKind::IpAddressLength),
            "{n}"
        );
    }
    // Context tags 9 and above are not GeneralName alternatives; universal tags are not either.
    assert_eq!(
        kind(san(&[ctx(9, false, b"x")]).unwrap_err()),
        Some(StructureKind::UnknownGeneralName)
    );
    assert_eq!(
        kind(san(&[utf8("x")]).unwrap_err()),
        Some(StructureKind::UnexpectedTag)
    );
    // registeredID: an object identifier's contents.
    assert!(san(&[ctx(8, false, &oid_contents(&[1, 2, 3]))]).is_ok());
    assert!(san(&[ctx(8, false, &[0x80])]).is_err());
    // otherName: type-id then [0] EXPLICIT with exactly one element.
    let other = |inner: &[u8]| ctx(0, true, &cat(&[&oid(&[1, 2, 3]), &ctx(0, true, inner)]));
    assert!(san(&[other(&utf8("x"))]).is_ok());
    assert_eq!(
        kind(san(&[other(&cat(&[&utf8("x"), &utf8("y")]))]).unwrap_err()),
        Some(StructureKind::ExtraField)
    );
    assert!(san(&[ctx(0, true, &oid(&[1, 2, 3]))]).is_err());
    // directoryName: a CHOICE, so [4] is explicit and wraps the SEQUENCE of RDNs.
    assert!(san(&[ctx(4, true, &name(&[cn("a")]))]).is_ok());
    assert_eq!(
        kind(san(&[ctx(4, true, &cn("a"))]).unwrap_err()),
        Some(StructureKind::UnexpectedTag),
        "an implicit [4] holding the RDN directly is not the module's encoding"
    );
    // x400Address and ediPartyName are kept as encodings.
    let names = san(&[
        ctx(3, true, &seq(&[])),
        ctx(5, true, &ctx(1, true, &utf8("x"))),
    ])
    .unwrap();
    assert_eq!(names.len(), 2);
}

#[test]
fn authority_key_identifier_rules() {
    let issuer = ctx(1, true, &ctx(2, false, b"a.example"));
    let serial = ctx(2, false, &[5]);
    let key = ctx(0, false, &[1, 2, 3]);
    let ok = |parts: &[&[u8]]| AuthorityKeyIdentifier::decode(l(seq(parts)), &P);
    assert!(ok(&[]).is_ok(), "all three components are optional");
    assert_eq!(ok(&[&key]).unwrap().key_identifier, Some(&[1u8, 2, 3][..]));
    let full = ok(&[&key, &issuer, &serial]).unwrap();
    assert_eq!(full.authority_cert_serial_number, Some(&[5u8][..]));
    for lone in [&issuer, &serial] {
        assert_eq!(
            kind(ok(&[lone]).unwrap_err()),
            Some(StructureKind::AuthorityKeyIdentifierPairing)
        );
    }
    // Order is the module's: key, issuer, serial.
    assert_eq!(
        kind(ok(&[&serial, &issuer]).unwrap_err()),
        Some(StructureKind::UnexpectedTag)
    );
    // The key identifier is an implicit primitive OCTET STRING.
    assert!(ok(&[&ctx(0, true, &[1])]).is_err());
    // A non-minimal serial is refused by DER.
    assert!(ok(&[&issuer, &ctx(2, false, &[0, 5])]).is_err());
}

fn subtree(base: &[u8], min: Option<&[u8]>, max: Option<&[u8]>) -> Vec<u8> {
    let mut parts: Vec<&[u8]> = vec![base];
    if let Some(m) = min {
        parts.push(m);
    }
    if let Some(m) = max {
        parts.push(m);
    }
    seq(&parts)
}

#[test]
fn name_constraints_structure() {
    let dns = ctx(2, false, b".example.com");
    let ip = ctx(7, false, &[10, 0, 0, 0, 255, 0, 0, 0]);
    let decode = |parts: &[&[u8]]| NameConstraints::decode(l(seq(parts)), &P);
    let permitted = |subtrees: &[Vec<u8>]| {
        let refs: Vec<&[u8]> = subtrees.iter().map(Vec::as_slice).collect();
        ctx(0, true, &cat(&refs))
    };
    let excluded = |subtrees: &[Vec<u8>]| {
        let refs: Vec<&[u8]> = subtrees.iter().map(Vec::as_slice).collect();
        ctx(1, true, &cat(&refs))
    };
    let both = decode(&[
        &permitted(&[subtree(&dns, None, None)]),
        &excluded(&[subtree(&ip, None, None)]),
    ])
    .unwrap();
    assert!(both.permitted.is_some() && both.excluded.is_some());
    // Neither subtree list: RFC 5280 4.2.1.10 paragraph 3 requires one.
    assert_eq!(
        kind(decode(&[]).unwrap_err()),
        Some(StructureKind::NothingPresent)
    );
    // minimum and maximum: an encoded default minimum is refused, others are read.
    let with_bounds = decode(&[&permitted(&[subtree(
        &dns,
        Some(&ctx(0, false, &[1])),
        Some(&ctx(1, false, &[7])),
    )])])
    .unwrap();
    let s = with_bounds.permitted.unwrap().iter().next().unwrap();
    assert_eq!((s.minimum, s.maximum), (1, Some(7)));
    assert_eq!(
        kind(
            decode(&[&permitted(&[subtree(
                &dns,
                Some(&ctx(0, false, &[0])),
                None
            )])])
            .unwrap_err()
        ),
        Some(StructureKind::DefaultEncoded)
    );
    assert_eq!(
        kind(
            decode(&[&permitted(&[subtree(
                &dns,
                None,
                Some(&ctx(1, false, &[0x80]))
            )])])
            .unwrap_err()
        ),
        Some(StructureKind::IntegerRange)
    );
    // An empty GeneralSubtrees, and a base iPAddress of address length rather than address-and-mask length.
    assert_eq!(
        kind(decode(&[&ctx(0, true, &[])]).unwrap_err()),
        Some(StructureKind::EmptySequence)
    );
    let short_ip = ctx(7, false, &[10, 0, 0, 0]);
    assert_eq!(
        kind(decode(&[&permitted(&[subtree(&short_ip, None, None)])]).unwrap_err()),
        Some(StructureKind::IpAddressLength)
    );
    // The order is permitted then excluded.
    assert!(
        decode(&[
            &excluded(&[subtree(&dns, None, None)]),
            &permitted(&[subtree(&dns, None, None)])
        ])
        .is_err()
    );
}

#[test]
fn certificate_policies_structure() {
    let info = |id: &[u64], quals: Option<&[u8]>| match quals {
        Some(q) => seq(&[&oid(id), q]),
        None => seq(&[&oid(id)]),
    };
    let one = |q: Vec<u8>| CertificatePolicies::decode(l(seq(&[&q])), &P);
    assert!(one(info(oids::ANY_POLICY, None)).is_ok());
    assert_eq!(
        kind(CertificatePolicies::decode(&seq(&[]), &P).unwrap_err()),
        Some(StructureKind::EmptySequence)
    );
    // policyQualifiers is `SEQUENCE SIZE (1..MAX)`: an empty one is refused.
    assert_eq!(
        kind(one(info(&[1, 2, 3], Some(&seq(&[])))).unwrap_err()),
        Some(StructureKind::EmptySequence)
    );
    let q = seq(&[&seq(&[&oid(oids::QT_CPS), &ia5("http://x")])]);
    let cp = one(info(&[1, 2, 3], Some(&q))).unwrap();
    let p = cp.iter().next().unwrap();
    assert_eq!(
        p.qualifiers().next().unwrap().qualifier,
        ia5("http://x").as_slice()
    );
    // A qualifier with only an identifier, and a policy identifier that is not an OID.
    let bad_q = seq(&[&seq(&[&oid(oids::QT_CPS)])]);
    assert_eq!(
        kind(one(info(&[1, 2, 3], Some(&bad_q))).unwrap_err()),
        Some(StructureKind::MissingField)
    );
    assert_eq!(
        kind(one(seq(&[&utf8("x")])).unwrap_err()),
        Some(StructureKind::UnexpectedTag)
    );
}

#[test]
fn crl_distribution_points_structure() {
    let uri = ctx(6, false, b"http://x/crl");
    let full = ctx(0, true, &ctx(0, true, &uri)); // [0] DistributionPointName wraps [0] fullName
    let rel = ctx(
        0,
        true,
        &ctx(1, true, &atv(oids::AT_COMMON_NAME, &utf8("a"))),
    );
    let reasons = ctx(1, false, &[6, 0x40]);
    let issuer = ctx(2, true, &uri);
    let dp = |parts: &[&[u8]]| CrlDistributionPoints::decode(l(seq(&[&seq(parts)])), &P);
    let all = dp(&[&full, &reasons, &issuer]).unwrap();
    let p = all.iter().next().unwrap();
    assert!(matches!(
        p.distribution_point,
        Some(DistributionPointName::FullName(_))
    ));
    assert_eq!(p.reasons.unwrap().bit_len(), 2);
    assert!(p.crl_issuer.is_some());
    let r = dp(&[&rel]).unwrap();
    assert!(matches!(
        r.iter().next().unwrap().distribution_point,
        Some(DistributionPointName::NameRelativeToCrlIssuer(_))
    ));
    assert!(
        dp(&[]).is_ok(),
        "every component of DistributionPoint is optional"
    );
    // An implicit [0] holding the GeneralNames directly (no CHOICE wrapper) is not the module's encoding.
    assert!(dp(&[&ctx(0, true, &uri)]).is_err());
    // Reasons in the wrong place.
    assert!(dp(&[&issuer, &reasons]).is_err());
    assert_eq!(
        kind(CrlDistributionPoints::decode(&seq(&[]), &P).unwrap_err()),
        Some(StructureKind::EmptySequence)
    );
}

#[test]
fn authority_info_access_structure() {
    let ad = |method: &[u64], loc: &[u8]| seq(&[&oid(method), loc]);
    let uri = ctx(6, false, b"http://x");
    let ok = AuthorityInfoAccess::decode(l(seq(&[&ad(oids::AD_OCSP, &uri)])), &P).unwrap();
    assert_eq!(
        ok.iter().next().unwrap().access_location,
        GeneralName::Uri("http://x")
    );
    assert_eq!(
        kind(AuthorityInfoAccess::decode(&seq(&[]), &P).unwrap_err()),
        Some(StructureKind::EmptySequence)
    );
    // The location is one GeneralName: a UTF8String is not.
    assert!(AuthorityInfoAccess::decode(&seq(&[&ad(oids::AD_OCSP, &utf8("x"))]), &P).is_err());
    assert_eq!(
        kind(AuthorityInfoAccess::decode(&seq(&[&seq(&[&oid(oids::AD_OCSP)])]), &P).unwrap_err()),
        Some(StructureKind::MissingField)
    );
}

#[test]
fn decode_dispatch_is_by_object_identifier_and_reports_malformed_values() {
    // A keyUsage extension whose value is a BOOLEAN: parsed as an extension, but not decodable as its type.
    let der = Cert::default()
        .extensions(&[extension(oids::KEY_USAGE, true, &boolean(true))])
        .build();
    let c = read(&der).unwrap();
    let e = c.tbs.extensions.find(oids::KEY_USAGE).unwrap();
    assert!(e.decode(&P).is_err());
}
