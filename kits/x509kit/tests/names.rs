//! Names: typed relative distinguished names, the `SET OF` order policy, attribute values, and the RFC 4514
//! renderer (display only).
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
use x509kit::display::Rfc4514;
use x509kit::{AttributeValue, Error, Name, Policy, StructureKind, oids, read, read_with};

fn render(der: &[u8]) -> String {
    let n = Name::decode(der, &Policy::LENIENT).unwrap();
    Rfc4514(n).to_string()
}

fn cn_of(value: Vec<u8>) -> Vec<u8> {
    name(&[rdn(&[atv(oids::AT_COMMON_NAME, &value)])])
}

fn kind(err: Error) -> StructureKind {
    match err {
        Error::Structure(s) => s.kind,
        Error::Der(e) => panic!("der {e}"),
    }
}

#[test]
fn rdns_and_attributes_are_typed_and_in_encoded_order() {
    let der = fixture("rfc5280_c1.der");
    let c = read(&der).unwrap();
    let rdns: Vec<_> = c.tbs.issuer.rdns().collect();
    assert_eq!(rdns.len(), 3);
    let types: Vec<_> = rdns
        .iter()
        .map(|r| {
            let attrs: Vec<_> = r.attributes().collect();
            assert_eq!(attrs.len(), 1);
            attrs[0].oid
        })
        .collect();
    assert!(oids::is(&types[0], oids::DOMAIN_COMPONENT));
    assert!(oids::is(&types[1], oids::DOMAIN_COMPONENT));
    assert!(oids::is(&types[2], oids::AT_COMMON_NAME));
    let last = rdns[2].attributes().next().unwrap();
    assert_eq!(
        last.typed_value().unwrap(),
        AttributeValue::Printable("Example CA")
    );
    let first = rdns[0].attributes().next().unwrap();
    assert_eq!(first.typed_value().unwrap(), AttributeValue::Ia5("com"));
    // The value slice is the whole encoding, with its identifier and length octets.
    assert_eq!(last.value[0], 0x13);
    assert_eq!(&last.value[2..], b"Example CA");
}

#[test]
fn issuer_must_not_be_empty_subject_may_be() {
    let empty_issuer = Cert {
        issuer: name(&[]),
        ..Cert::default()
    }
    .build();
    assert_eq!(
        kind(read(&empty_issuer).unwrap_err()),
        StructureKind::EmptyIssuer
    );
    let empty_subject = Cert {
        subject: name(&[]),
        ..Cert::default()
    }
    .build();
    let c = read(&empty_subject).unwrap();
    assert!(c.tbs.subject.is_empty());
    assert_eq!(c.tbs.subject.rdns().count(), 0);
    assert_eq!(Rfc4514(c.tbs.subject).to_string(), "");
}

#[test]
fn a_relative_distinguished_name_needs_an_attribute_and_a_set_tag() {
    let empty_rdn = Cert {
        subject: name(&[set(&[])]),
        ..Cert::default()
    }
    .build();
    assert_eq!(
        kind(read(&empty_rdn).unwrap_err()),
        StructureKind::EmptyRelativeDistinguishedName
    );
    // A SEQUENCE where the SET OF belongs.
    let wrong = Cert {
        subject: name(&[seq(&[&atv(oids::AT_COMMON_NAME, &utf8("x"))])]),
        ..Cert::default()
    }
    .build();
    assert_eq!(
        kind(read(&wrong).unwrap_err()),
        StructureKind::UnexpectedTag
    );
    // An attribute with a third component, and one with no value.
    let three = seq(&[&oid(oids::AT_COMMON_NAME), &utf8("x"), &utf8("y")]);
    let bad = Cert {
        subject: name(&[rdn_raw(&[three])]),
        ..Cert::default()
    }
    .build();
    assert_eq!(kind(read(&bad).unwrap_err()), StructureKind::ExtraField);
    let none = seq(&[&oid(oids::AT_COMMON_NAME)]);
    let bad = Cert {
        subject: name(&[rdn_raw(&[none])]),
        ..Cert::default()
    }
    .build();
    assert_eq!(kind(read(&bad).unwrap_err()), StructureKind::MissingField);
}

#[test]
fn set_of_order_is_strict_by_default_and_the_policy_flag_accepts_input_order() {
    // CN=Multi then OU=Unit: the CN attribute encodes one octet longer, so DER puts OU first.
    let ou = atv(oids::AT_ORGANIZATIONAL_UNIT_NAME, &utf8("Unit"));
    let cn = atv(oids::AT_COMMON_NAME, &utf8("Multi"));
    let unordered = Cert {
        subject: name(&[rdn_raw(&[cn.clone(), ou.clone()])]),
        ..Cert::default()
    }
    .build();
    assert_eq!(
        kind(read(&unordered).unwrap_err()),
        StructureKind::SetOfOrder
    );
    let lenient = Policy {
        accept_unordered_set_of: true,
        ..Policy::STRICT
    };
    let c = read_with(&unordered, &lenient).unwrap();
    let attrs: Vec<_> = c.tbs.subject.rdns().next().unwrap().attributes().collect();
    assert!(
        oids::is(&attrs[0].oid, oids::AT_COMMON_NAME),
        "input order is kept"
    );
    assert_eq!(Rfc4514(c.tbs.subject).to_string(), "CN=Multi+OU=Unit");
    // DER order reads strict.
    let ordered = Cert {
        subject: name(&[rdn(&[ou, cn])]),
        ..Cert::default()
    }
    .build();
    let c = read(&ordered).unwrap();
    assert_eq!(Rfc4514(c.tbs.subject).to_string(), "OU=Unit+CN=Multi");
    // The comparison pads the shorter encoding with zero octets (X.690 11.6): equal prefixes order by length
    // only through the padding, so a value that extends another sorts after it.
    let short = atv(oids::AT_COMMON_NAME, &utf8("a"));
    let long = atv(oids::AT_COMMON_NAME, &utf8("ab"));
    let ok = Cert {
        subject: name(&[rdn_raw(&[short.clone(), long.clone()])]),
        ..Cert::default()
    }
    .build();
    assert!(read(&ok).is_ok());
    let bad = Cert {
        subject: name(&[rdn_raw(&[long, short])]),
        ..Cert::default()
    }
    .build();
    assert_eq!(kind(read(&bad).unwrap_err()), StructureKind::SetOfOrder);
}

#[test]
fn openssl_multi_valued_rdns_are_in_der_order_and_read_strict() {
    // The tlskit-der work observed `OU=Unit+CN=Multi` written "in input order" and read by x509read, and took
    // that to mean the SET OF order is not checked. It is checked: DER compares whole encodings, so the
    // attribute with the shorter encoding (a shorter value, as OU=Unit against CN=Multi) sorts first whatever
    // the type arcs are. OpenSSL 3.5.6 wrote DER order in both fixtures (docs/notes/oracles.md).
    for (file, first_oid, text) in [
        (
            "multi.der",
            oids::AT_ORGANIZATIONAL_UNIT_NAME,
            "O=Org,OU=Unit+CN=Multi,C=US",
        ),
        (
            "multi2.der",
            oids::AT_ORGANIZATIONAL_UNIT_NAME,
            "O=Org,OU=U+CN=Long Common Name Here,C=US",
        ),
    ] {
        let der = fixture(file);
        let c = read(&der).unwrap_or_else(|e| panic!("{file}: {e}"));
        let rdn = c.tbs.subject.rdns().nth(1).unwrap();
        let attrs: Vec<_> = rdn.attributes().collect();
        assert_eq!(attrs.len(), 2, "{file}");
        assert!(oids::is(&attrs[0].oid, first_oid), "{file}");
        assert_eq!(Rfc4514(c.tbs.subject).to_string(), text, "{file}");
    }
    // OpenSSL's own RFC 2253 line lists the multi-valued RDN in the reverse order; RFC 4514 2.2 allows any.
    let captured = String::from_utf8(fixture("multi.names.txt")).unwrap();
    assert!(captured.contains("subject=O=Org,CN=Multi+OU=Unit,C=US"));
}

#[test]
fn typed_values_check_the_alphabet_of_their_type() {
    // The attribute needs to outlive the name bytes; leak the small buffer for the test.
    let leak = |v: Vec<u8>| -> &'static [u8] { Box::leak(cn_of(v).into_boxed_slice()) };
    let typed = |v: Vec<u8>| {
        let n = Name::decode(leak(v), &Policy::STRICT).unwrap();
        n.rdns()
            .next()
            .unwrap()
            .attributes()
            .next()
            .unwrap()
            .typed_value()
    };
    assert_eq!(
        typed(utf8("Zo\u{eb}")).unwrap(),
        AttributeValue::Utf8("Zo\u{eb}")
    );
    assert_eq!(
        typed(printable("A b")).unwrap(),
        AttributeValue::Printable("A b")
    );
    assert_eq!(typed(ia5("a@b")).unwrap(), AttributeValue::Ia5("a@b"));
    assert_eq!(
        typed(tlv(0x12, b"123 4")).unwrap(),
        AttributeValue::Numeric("123 4")
    );
    assert_eq!(
        typed(tlv(0x14, &[0xe9])).unwrap(),
        AttributeValue::Teletex(&[0xe9])
    );
    assert_eq!(
        typed(tlv(0x1e, &[0, 0x41])).unwrap(),
        AttributeValue::Bmp(&[0, 0x41])
    );
    assert_eq!(
        typed(tlv(0x1c, &[0, 0, 0, 0x41])).unwrap(),
        AttributeValue::Universal(&[0, 0, 0, 0x41])
    );
    assert!(matches!(typed(int(5)).unwrap(), AttributeValue::Other(_)));
    // Alphabet violations: `*` is not printable, 0x80 is not 7-bit, an overlong UTF-8 sequence is invalid.
    assert!(typed(printable("a*b")).is_err());
    assert!(typed(ia5("a")).is_ok());
    assert!(typed(tlv(0x16, &[0x80])).is_err());
    assert!(typed(tlv(0x0c, &[0xc0, 0x80])).is_err());
    assert!(typed(tlv(0x1e, &[0])).is_err());
    // The reader itself keeps such a certificate: the value is bytes there, checked on demand.
    let der = Cert {
        subject: cn_of(printable("a*b")),
        ..Cert::default()
    }
    .build();
    assert!(read(&der).is_ok());
}

#[test]
fn rfc_4514_orders_last_to_first_and_joins_multi_valued_rdns_with_plus() {
    let n = name(&[
        rdn(&[atv(oids::DOMAIN_COMPONENT, &ia5("com"))]),
        rdn(&[atv(oids::DOMAIN_COMPONENT, &ia5("example"))]),
        rdn(&[
            atv(oids::AT_COMMON_NAME, &utf8("Example CA")),
            atv(oids::AT_ORGANIZATIONAL_UNIT_NAME, &utf8("Ops")),
        ]),
    ]);
    assert_eq!(render(&n), "OU=Ops+CN=Example CA,DC=example,DC=com");
    // The RFC 5280 C.1 issuer, which RFC 5280 writes `cn=Example CA,dc=example,dc=com`: descriptors are
    // case-insensitive and RFC 4514 3 lists them in upper case.
    let der = fixture("rfc5280_c1.der");
    let c = read(&der).unwrap();
    assert_eq!(
        Rfc4514(c.tbs.issuer).to_string(),
        "CN=Example CA,DC=example,DC=com"
    );
}

#[test]
fn rfc_4514_short_names_are_the_nine_of_section_3() {
    let table: &[(&[u64], &str)] = &[
        (oids::AT_COMMON_NAME, "CN"),
        (oids::AT_LOCALITY_NAME, "L"),
        (oids::AT_STATE_OR_PROVINCE_NAME, "ST"),
        (oids::AT_ORGANIZATION_NAME, "O"),
        (oids::AT_ORGANIZATIONAL_UNIT_NAME, "OU"),
        (oids::AT_COUNTRY_NAME, "C"),
        (oids::AT_STREET_ADDRESS, "STREET"),
        (oids::DOMAIN_COMPONENT, "DC"),
        (oids::USER_ID, "UID"),
    ];
    for &(arcs, short) in table {
        let n = name(&[rdn(&[atv(arcs, &utf8("v"))])]);
        assert_eq!(render(&n), format!("{short}=v"));
    }
    // Any other type is the dotted-decimal object identifier and a `#` value (2.3, 2.4).
    let n = name(&[rdn(&[atv(oids::AT_SURNAME, &utf8("v"))])]);
    assert_eq!(render(&n), "2.5.4.4=#0C0176");
    let n = name(&[rdn(&[atv(oids::EMAIL_ADDRESS, &ia5("a@b"))])]);
    assert_eq!(render(&n), "1.2.840.113549.1.9.1=#1603614062");
}

#[test]
fn rfc_4514_escapes_the_characters_of_section_2_4() {
    let cases: &[(&str, &str)] = &[
        ("plain", "plain"),
        ("", ""),
        (" lead", "\\ lead"),
        ("trail ", "trail\\ "),
        (" ", "\\ "),
        ("  ", r"\ \ "),
        ("#hash", "\\#hash"),
        ("in#side", "in#side"),
        ("a,b", "a\\,b"),
        ("a+b", "a\\+b"),
        ("a\"b", "a\\\"b"),
        ("a;b", r"a\;b"),
        ("a<b>c", "a\\<b\\>c"),
        ("a\\b", "a\\\\b"),
        ("a=b", "a=b"),
        ("mid space", "mid space"),
        ("a\u{0}b", "a\\00b"),
        ("a\u{1}b\u{1f}c\u{7f}d", "a\\01b\\1Fc\\7Fd"),
        ("tab\there", "tab\\09here"),
        ("line\nbreak", "line\\0Abreak"),
        ("Zo\u{eb}", "Zo\u{eb}"),
        ("\u{4e2d}\u{6587}", "\u{4e2d}\u{6587}"),
    ];
    for &(input, expected) in cases {
        assert_eq!(
            render(&cn_of(utf8(input))),
            format!("CN={expected}"),
            "{input:?}"
        );
    }
    // The captured OpenSSL line for a value with `<`, `>` and `;` escapes them the same way.
    let captured = String::from_utf8(fixture("utf8.names.txt")).unwrap();
    assert!(captured.contains(r"CN=Zo\C3\AB \<x\>\; Co"));
    let der = fixture("utf8.der");
    let c = read(&der).unwrap();
    assert_eq!(
        Rfc4514(c.tbs.subject).to_string(),
        "CN=Zo\u{eb} \\<x\\>\\; Co"
    );
    // OpenSSL's RFC 2253 line for rsa1024.der is `O=Example\, \"Q\" Inc,CN=RSA Test`: the encoded order is CN
    // then O, and the same escapes apply.
    let rsa_der = fixture("rsa1024.der");
    let rsa = read(&rsa_der).unwrap();
    assert_eq!(
        Rfc4514(rsa.tbs.subject).to_string(),
        r#"O=Example\, \"Q\" Inc,CN=RSA Test"#
    );
}

#[test]
fn rfc_4514_prints_other_string_types_and_unprintable_values_without_failing() {
    // BMPString: UTF-16BE; a surrogate unit is not a scalar value and prints in the `#` form.
    assert_eq!(
        render(&cn_of(tlv(0x1e, &[0, 0x41, 0x26, 0x3a]))),
        "CN=A\u{263a}"
    );
    assert_eq!(render(&cn_of(tlv(0x1e, &[0xd8, 0x00]))), "CN=#1E02D800");
    assert_eq!(
        render(&cn_of(tlv(0x1e, &[0, 0x41, 0]))),
        "CN=#1E030041".to_owned() + "00"
    );
    // UniversalString: UCS-4BE.
    assert_eq!(
        render(&cn_of(tlv(0x1c, &[0, 1, 0xf6, 0x00]))),
        "CN=\u{1f600}"
    );
    assert_eq!(
        render(&cn_of(tlv(0x1c, &[0, 0x11, 0, 0]))),
        "CN=#1C040011".to_owned() + "0000"
    );
    // TeletexString has no mapping here; a value of another type is the hex of its encoding.
    assert_eq!(render(&cn_of(tlv(0x14, &[0x41, 0xe9]))), "CN=#140241E9");
    assert_eq!(render(&cn_of(int(5))), "CN=#020105");
    // A string that is not valid for its type: printed as hex, not refused.
    assert_eq!(render(&cn_of(tlv(0x0c, &[0xc0, 0x80]))), "CN=#0C02C080");
    assert_eq!(
        render(&cn_of(tlv(0x13, b"a*b"))),
        "CN=#13036".to_owned() + "12A62"
    );
}

#[test]
fn rfc_4514_object_identifier_with_a_huge_arc_does_not_panic() {
    // An arc of 203 bits does not fit 128 bits: it prints as its exact decimal value (the older placeholder
    // `<arc:HEX>` is kept only for an arc wider than `display::MAX_ARC_OCTETS`; `names_more` covers both).
    let mut contents = vec![0x55, 0x04];
    contents.extend(std::iter::repeat_n(0xff, 28));
    contents.push(0x7f);
    let attr = seq(&[&tlv(0x06, &contents), &utf8("x")]);
    let n = name(&[rdn_raw(&[attr])]);
    let text = render(&n);
    assert_eq!(
        text,
        "2.5.4.12855504354071922204335696738729300820177623950262342682411007=#0C0178"
    );
}

#[test]
fn rfc_4514_elides_beyond_the_table_and_keeps_the_last_names() {
    let rdns: Vec<Vec<u8>> = (0..300).map(|i| cn(&format!("n{i}"))).collect();
    let n = name(&rdns);
    let text = render(&n);
    let parts: Vec<&str> = text.split(',').collect();
    // 256 names, last first, then the marker.
    assert_eq!(parts.len(), 257);
    assert_eq!(parts[0], "CN=n299");
    assert_eq!(parts[255], "CN=n44");
    assert_eq!(parts[256], "<44 more elided>");
    // Exactly at the limit nothing is elided.
    let at: Vec<Vec<u8>> = (0..256).map(|i| cn(&format!("n{i}"))).collect();
    let text = render(&name(&at));
    assert!(!text.contains("elided"));
    assert!(text.ends_with("CN=n0"));
}

#[test]
fn names_inside_an_extension_decode_with_the_same_rules() {
    let n = name(&[cn("a")]);
    assert!(Name::decode(&n, &Policy::STRICT).is_ok());
    let mut trailing = n.clone();
    trailing.push(0);
    assert!(Name::decode(&trailing, &Policy::STRICT).is_err());
    assert!(Name::decode(&utf8("x"), &Policy::STRICT).is_err());
    // An empty name is a valid `Name` here (the issuer rule belongs to the certificate).
    assert!(
        Name::decode(&name(&[]), &Policy::STRICT)
            .unwrap()
            .is_empty()
    );
}

fn render_with(der: &[u8], teletex: x509kit::display::TeletexDisplay) -> String {
    let n = Name::decode(der, &Policy::LENIENT).unwrap();
    Rfc4514(n).with_teletex(teletex).to_string()
}

#[test]
fn teletex_display_defaults_to_hex_and_latin1_is_opt_in() {
    use x509kit::display::TeletexDisplay::{Hex, Latin1};
    assert_eq!(x509kit::display::TeletexDisplay::default(), Hex);
    let accented = cn_of(tlv(0x14, &[0x41, 0xe9]));
    // The default rendering and the explicit Hex one are the one the crate always had.
    assert_eq!(render(&accented), "CN=#140241E9");
    assert_eq!(render_with(&accented, Hex), "CN=#140241E9");
    // Opt in: each octet is the ISO 8859-1 character (OpenSSL 3.5.6 prints this octet as the same letter,
    // `docs/notes/names.md`).
    assert_eq!(render_with(&accented, Latin1), "CN=A\u{e9}");
    assert_eq!(render_with(&cn_of(tlv(0x14, &[0xff])), Latin1), "CN=\u{ff}");
    assert_eq!(render_with(&cn_of(tlv(0x14, b"plain")), Latin1), "CN=plain");
    assert_eq!(
        render_with(&cn_of(tlv(0x14, b"plain")), Hex),
        "CN=#1405706C61696E"
    );
}

#[test]
fn latin1_teletex_is_escaped_like_any_other_string() {
    use x509kit::display::TeletexDisplay::Latin1;
    let case = |octets: &[u8]| render_with(&cn_of(tlv(0x14, octets)), Latin1);
    assert_eq!(case(b"a,b+c"), "CN=a\\,b\\+c");
    assert_eq!(case(b" x"), "CN=\\ x");
    assert_eq!(case(b"x "), "CN=x\\ ");
    assert_eq!(case(b"#x"), "CN=\\#x");
    assert_eq!(case(&[0x00]), "CN=\\00");
    assert_eq!(case(&[0x1b]), "CN=\\1B");
    // The C1 control U+0085 is two UTF-8 octets, both escaped; U+00A0 is a printable character.
    assert_eq!(case(&[0x85]), "CN=\\C2\\85");
    assert_eq!(case(&[0xa0]), "CN=\u{a0}");
    // An empty value has no character: it is empty, not `#1400`.
    assert_eq!(case(b""), "CN=");
    assert_eq!(
        render_with(
            &cn_of(tlv(0x14, b"")),
            x509kit::display::TeletexDisplay::Hex
        ),
        "CN=#1400"
    );
}

#[test]
fn the_teletex_mode_changes_nothing_but_teletex_values_of_listed_types() {
    use x509kit::display::TeletexDisplay::{Hex, Latin1};
    let n = name(&[
        rdn(&[atv(oids::AT_COUNTRY_NAME, &printable("US"))]),
        rdn(&[
            atv(oids::AT_ORGANIZATION_NAME, &tlv(0x14, &[0x53, 0xe9])),
            atv(oids::AT_ORGANIZATIONAL_UNIT_NAME, &utf8("u")),
        ]),
        rdn(&[atv(oids::AT_COMMON_NAME, &tlv(0x1e, &[0, 0x41]))]),
        rdn(&[atv(oids::AT_LOCALITY_NAME, &int(5))]),
        // A type without a short name is `#` whatever the mode, as is any type of value that is not a string.
        rdn(&[atv(oids::AT_TITLE, &tlv(0x14, &[0x78]))]),
    ]);
    assert_eq!(
        render_with(&n, Hex),
        "2.5.4.12=#140178,L=#020105,CN=A,OU=u+O=#140253E9,C=US"
    );
    assert_eq!(
        render_with(&n, Latin1),
        "2.5.4.12=#140178,L=#020105,CN=A,OU=u+O=S\u{e9},C=US"
    );
    assert_eq!(render(&n), render_with(&n, Hex));
}
