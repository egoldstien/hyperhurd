//! Stand-alone `SubjectPublicKeyInfo::decode`, `rsa_public_key`, `ec_public_key` and the `Curve` enum.
#![allow(
    clippy::cast_possible_truncation,
    clippy::doc_markdown,
    clippy::items_after_statements,
    clippy::too_many_lines
)]

mod common;

use berkit::ErrorClass;
use berkit::Mode;
use common::*;
use x509kit::{
    Curve, EcPublicKey, Error, ObjectIdentifier, PointForm, Policy, RsaPublicKey, StructureKind,
    SubjectPublicKeyInfo, oids, read,
};

/// The structure error kind, panicking on a DER error.
fn kind<T: std::fmt::Debug>(res: Result<T, Error>) -> StructureKind {
    match res.unwrap_err() {
        Error::Structure(s) => s.kind,
        Error::Der(e) => panic!("der {e}"),
    }
}

fn der_class<T: std::fmt::Debug>(res: Result<T, Error>) -> ErrorClass {
    match res.unwrap_err() {
        Error::Der(e) => e.class,
        Error::Structure(s) => panic!("structure {s:?}"),
    }
}

fn offset<T: std::fmt::Debug>(res: Result<T, Error>) -> usize {
    match res.unwrap_err() {
        Error::Der(e) => e.offset,
        Error::Structure(s) => s.offset,
    }
}

/// The octets of the colon-separated hex block that follows `marker` in OpenSSL's text.
fn text_hex(text: &str, marker: &str) -> Vec<u8> {
    let at = text.find(marker).unwrap() + marker.len();
    let mut out = Vec::new();
    for line in text[at..].lines().skip(1) {
        let t = line.trim();
        if t.is_empty() || !t.chars().all(|c| c.is_ascii_hexdigit() || c == ':') {
            break;
        }
        out.extend(hex(&t.replace(':', "")));
    }
    out
}

fn fixture_text(name: &str) -> String {
    String::from_utf8(fixture(name)).unwrap()
}

fn rsa_alg() -> Vec<u8> {
    alg(oids::RSA_ENCRYPTION, Some(&null()))
}

fn rsa_key(n: &[u8], e: &[u8]) -> Vec<u8> {
    seq(&[&tlv(2, n), &tlv(2, e)])
}

fn rsa_spki(key: &[u8]) -> Vec<u8> {
    seq(&[&rsa_alg(), &bits(0, key)])
}

fn ec_alg(curve: &[u64]) -> Vec<u8> {
    alg(oids::ID_EC_PUBLIC_KEY, Some(&oid(curve)))
}

fn ec_spki(curve: &[u64], point: &[u8]) -> Vec<u8> {
    seq(&[&ec_alg(curve), &bits(0, point)])
}

fn oid_of(arcs: &[u64]) -> ObjectIdentifier<'static> {
    ObjectIdentifier::decode(l(oid_contents(arcs)), Mode::Der).unwrap()
}

fn decode(spki: &[u8]) -> SubjectPublicKeyInfo<'_> {
    SubjectPublicKeyInfo::decode(spki).unwrap()
}

#[test]
fn a_stand_alone_spki_decodes_exactly_and_equals_the_one_in_the_certificate() {
    for name in ["rsa1024.der", "ec_full.der", "gentime.der", "ed25519.der"] {
        let der = fixture(name);
        let cert = read(&der).unwrap();
        let spki = cert.tbs.spki.encoding;
        let alone = SubjectPublicKeyInfo::decode(spki).unwrap();
        assert_eq!(alone, cert.tbs.spki, "{name}");
        assert_eq!(alone.encoding, spki);
        assert_eq!(
            SubjectPublicKeyInfo::decode_with(spki, &Policy::LENIENT).unwrap(),
            alone
        );
        // Exact length: any trailing octet, any proper prefix, and the empty input are errors.
        let mut trailing = spki.to_vec();
        trailing.push(0);
        assert_eq!(
            der_class(SubjectPublicKeyInfo::decode(&trailing)),
            ErrorClass::TrailingData,
            "{name}"
        );
        for n in 0..spki.len() {
            assert!(
                SubjectPublicKeyInfo::decode(&spki[..n]).is_err(),
                "{name} {n}"
            );
        }
        // No single-bit flip panics, in the decoder or in either accessor.
        for i in 0..spki.len() {
            for bit in 0..8 {
                let mut v = spki.to_vec();
                v[i] ^= 1 << bit;
                if let Ok(s) = SubjectPublicKeyInfo::decode(&v) {
                    let _ = (s.rsa_public_key(), s.ec_public_key());
                }
            }
        }
    }
}

#[test]
fn a_stand_alone_spki_refuses_what_is_not_an_algorithm_and_a_bit_string() {
    let alg_ok = rsa_alg();
    let key = bits(0, &rsa_key(&[0x00, 0xc1], &[3]));
    let tag = |v: &[u8]| SubjectPublicKeyInfo::decode(v).map(|_| ());
    // Not a SEQUENCE.
    assert_eq!(
        kind(tag(&set(&[&alg_ok, &key]))),
        StructureKind::UnexpectedTag
    );
    // Key is not a BIT STRING.
    assert_eq!(
        kind(tag(&seq(&[&alg_ok, &octets(&[1])]))),
        StructureKind::UnexpectedTag
    );
    // Missing key, extra component.
    assert_eq!(kind(tag(&seq(&[&alg_ok]))), StructureKind::MissingField);
    assert_eq!(
        kind(tag(&seq(&[&alg_ok, &key, &null()]))),
        StructureKind::ExtraField
    );
    // Algorithm is not a SEQUENCE.
    assert_eq!(
        kind(tag(&seq(&[&oid(oids::RSA_ENCRYPTION), &key]))),
        StructureKind::UnexpectedTag
    );
    // A BER indefinite length is refused (DER only).
    let mut ber = vec![0x30, 0x80];
    ber.extend(&alg_ok);
    ber.extend(&key);
    ber.extend([0, 0]);
    assert!(tag(&ber).is_err());
    // A depth bomb is bounded by the policy limits, not the stack.
    let mut deep = vec![0x30, 0x80];
    deep.extend(std::iter::repeat_n([0x30u8, 0x80], 10_000).flatten());
    assert!(tag(&deep).is_err());
    // Unused bits that are not zero are a DER error.
    assert!(tag(&seq(&[&alg_ok, &tlv(3, &[1, 0xff])])).is_err());
    // The policy limit is applied: a depth of 1 cannot hold a SEQUENCE of SEQUENCE.
    let tight = Policy {
        limits: berkit::tlv::Limits {
            max_depth: 1,
            max_content_length: 1 << 24,
        },
        ..Policy::STRICT
    };
    let good = rsa_spki(&rsa_key(&[0x00, 0xc1], &[3]));
    assert!(SubjectPublicKeyInfo::decode_with(&good, &tight).is_err());
    assert!(SubjectPublicKeyInfo::decode(&good).is_ok());
}

#[test]
fn rsa_keys_equal_what_openssl_printed() {
    let der = fixture("rsa1024.der");
    let text = fixture_text("rsa1024.txt");
    let modulus = text_hex(&text, "Modulus:");
    assert_eq!(modulus.len(), 129);
    assert_eq!(modulus[0], 0, "the modulus has a sign pad octet");
    let cert = read(&der).unwrap();
    let key = SubjectPublicKeyInfo::decode(cert.tbs.spki.encoding)
        .unwrap()
        .rsa_public_key()
        .unwrap();
    assert_eq!(key.modulus, &modulus[..]);
    assert_eq!(key.modulus_magnitude(), &modulus[1..]);
    assert_eq!(key.exponent, [0x01, 0x00, 0x01]);
    assert_eq!(key.exponent_magnitude(), [0x01, 0x00, 0x01]);
    // The same values through the certificate's own SPKI.
    assert_eq!(cert.tbs.spki.rsa_public_key().unwrap(), key);
    // The key is a subslice of the input.
    let spki = cert.tbs.spki.encoding;
    let lo = spki.as_ptr() as usize;
    let at = key.modulus.as_ptr() as usize;
    assert!(at >= lo && at + key.modulus.len() <= lo + spki.len());
}

#[test]
fn rsa_magnitudes_drop_exactly_one_pad_octet() {
    let k = RsaPublicKey {
        modulus: &[0x00, 0x80, 0x01],
        exponent: &[0x03],
    };
    assert_eq!(k.modulus_magnitude(), [0x80, 0x01]);
    assert_eq!(k.exponent_magnitude(), [0x03]);
    let z = RsaPublicKey {
        modulus: &[0x00],
        exponent: &[0x00],
    };
    assert_eq!(z.modulus_magnitude(), [0x00]);
    // Through the accessor, a modulus without the top bit set has no pad and is returned as encoded.
    let spki = rsa_spki(&rsa_key(&[0x7f, 0x01], &[0x00, 0xff]));
    let key = decode(&spki).rsa_public_key().unwrap();
    assert_eq!(key.modulus, [0x7f, 0x01]);
    assert_eq!(key.exponent, [0x00, 0xff]);
    assert_eq!(key.exponent_magnitude(), [0xff]);
}

#[test]
fn rsa_refuses_parameters_other_than_null_and_other_algorithms() {
    let key = bits(0, &rsa_key(&[0x00, 0xc1], &[3]));
    let with = |params: Option<&[u8]>| {
        let s = seq(&[&alg(oids::RSA_ENCRYPTION, params), &key]);
        decode(l(s)).rsa_public_key()
    };
    assert!(with(Some(&null())).is_ok());
    // RFC 3279 2.3.1 and RFC 8017 A.1: the parameters are NULL; absent is refused.
    assert_eq!(kind(with(None)), StructureKind::KeyParameters);
    assert_eq!(
        kind(with(Some(&oid(oids::SECP256R1)))),
        StructureKind::KeyParameters
    );
    assert_eq!(
        kind(with(Some(&tlv(5, &[0])))),
        StructureKind::KeyParameters
    );
    assert_eq!(kind(with(Some(&seq(&[])))), StructureKind::KeyParameters);
    // The offset of the refused parameters is their offset in the SPKI.
    let s = seq(&[&alg(oids::RSA_ENCRYPTION, Some(&seq(&[]))), &key]);
    assert_eq!(offset(decode(&s).rsa_public_key()), 2 + 2 + 11);
    // Another algorithm: EC, Ed25519.
    let ec = ec_spki(oids::SECP256R1, &[4; 65]);
    assert_eq!(
        kind(decode(&ec).rsa_public_key()),
        StructureKind::WrongKeyAlgorithm
    );
    let ed = seq(&[&alg(oids::ID_ED25519, None), &bits(0, &[7; 32])]);
    assert_eq!(
        kind(decode(&ed).rsa_public_key()),
        StructureKind::WrongKeyAlgorithm
    );
}

#[test]
fn rsa_key_bits_are_one_minimal_sequence_of_two_positive_integers() {
    let rsa = |key: &[u8]| {
        let s = rsa_spki(key);
        decode(l(s)).rsa_public_key()
    };
    let good = rsa_key(&[0x00, 0xc1], &[3]);
    assert!(rsa(&good).is_ok());
    // Trailing octets after the SEQUENCE, in the BIT STRING.
    let mut t = good.clone();
    t.push(0);
    assert_eq!(der_class(rsa(&t)), ErrorClass::TrailingData);
    // Not a SEQUENCE, one or three integers.
    assert_eq!(
        kind(rsa(&tlv(2, &[0x00, 0xc1]))),
        StructureKind::UnexpectedTag
    );
    assert_eq!(kind(rsa(&seq(&[&int(5)]))), StructureKind::MissingField);
    assert_eq!(
        kind(rsa(&seq(&[&int(5), &int(3), &int(1)]))),
        StructureKind::ExtraField
    );
    assert_eq!(kind(rsa(&seq(&[]))), StructureKind::MissingField);
    // An element that is not an INTEGER.
    assert_eq!(
        kind(rsa(&seq(&[&octets(&[5]), &int(3)]))),
        StructureKind::UnexpectedTag
    );
    assert_eq!(
        kind(rsa(&seq(&[&int(5), &null()]))),
        StructureKind::UnexpectedTag
    );
    // Zero and negative values (RFC 8017 A.1.1 names n and e; positivity is this crate's rule).
    assert_eq!(kind(rsa(&rsa_key(&[0], &[3]))), StructureKind::NotPositive);
    assert_eq!(
        kind(rsa(&rsa_key(&[0x00, 0xc1], &[0]))),
        StructureKind::NotPositive
    );
    assert_eq!(
        kind(rsa(&rsa_key(&[0xc1], &[3]))),
        StructureKind::NotPositive
    );
    assert_eq!(
        kind(rsa(&rsa_key(&[0x00, 0xc1], &[0xff]))),
        StructureKind::NotPositive
    );
    // A non-minimal INTEGER is a DER error (a redundant pad octet).
    assert_eq!(
        der_class(rsa(&rsa_key(&[0x00, 0x7f], &[3]))),
        ErrorClass::NonMinimalInteger
    );
    assert_eq!(
        der_class(rsa(&rsa_key(&[0x00, 0xc1], &[0x00, 0x03]))),
        ErrorClass::NonMinimalInteger
    );
    // Empty INTEGER contents.
    assert_eq!(
        der_class(rsa(&seq(&[&tlv(2, &[]), &int(3)]))),
        ErrorClass::BadContents
    );
    // Indefinite length inside the key bits.
    assert!(rsa(&[0x30, 0x80, 0x02, 0x01, 0x05, 0x02, 0x01, 0x03, 0, 0]).is_err());
    // Unused bits, and an empty BIT STRING.
    let unused = seq(&[
        &rsa_alg(),
        &tlv(3, &[1, 0x30, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x02]),
    ]);
    assert_eq!(
        kind(decode(&unused).rsa_public_key()),
        StructureKind::KeyBitString
    );
    let empty = seq(&[&rsa_alg(), &bits(0, &[])]);
    assert_eq!(
        kind(decode(&empty).rsa_public_key()),
        StructureKind::KeyBitString
    );
}

#[test]
fn rsa_error_offsets_count_from_the_start_of_the_spki() {
    let key = rsa_key(&[0], &[3]);
    let s = rsa_spki(&key);
    let at = s.windows(key.len()).position(|w| w == key).unwrap();
    // The zero modulus is the first element of the key: SEQUENCE header is 2 octets.
    assert_eq!(offset(decode(&s).rsa_public_key()), at + 2);
    let bad = rsa_key(&[0x00, 0x7f], &[3]);
    let s = rsa_spki(&bad);
    let at = s.windows(bad.len()).position(|w| w == bad).unwrap();
    assert_eq!(offset(decode(&s).rsa_public_key()), at + 2 + 2);
    // The key bits' own offset for a bit string that is not whole octets.
    let empty = seq(&[&rsa_alg(), &bits(0, &[])]);
    assert_eq!(offset(decode(&empty).rsa_public_key()), empty.len());
}

#[test]
fn ec_keys_equal_what_openssl_printed() {
    for (name, curve, bits) in [
        ("ec_full", Curve::Secp256r1, 65),
        ("gentime", Curve::Secp384r1, 97),
    ] {
        let der = fixture(&format!("{name}.der"));
        let text = fixture_text(&format!("{name}.txt"));
        let point = text_hex(&text, "pub:");
        assert_eq!(point.len(), bits);
        let cert = read(&der).unwrap();
        let key = SubjectPublicKeyInfo::decode(cert.tbs.spki.encoding)
            .unwrap()
            .ec_public_key()
            .unwrap();
        assert_eq!(
            key,
            EcPublicKey {
                curve,
                point: &point,
                form: PointForm::Uncompressed,
            }
        );
        assert_eq!(cert.tbs.spki.ec_public_key().unwrap(), key);
    }
    assert!(fixture_text("ec_full.txt").contains("ASN1 OID: prime256v1"));
    assert!(fixture_text("gentime.txt").contains("ASN1 OID: secp384r1"));
}

#[test]
fn ec_point_form_is_the_first_octet_and_the_point_is_not_validated() {
    let ec = |point: &[u8]| {
        let s = ec_spki(oids::SECP256R1, point);
        decode(l(s)).ec_public_key()
    };
    let uncompressed = ec(&[4, 1, 2, 3]).unwrap();
    assert_eq!(uncompressed.form, PointForm::Uncompressed);
    assert_eq!(
        uncompressed.point,
        [4, 1, 2, 3],
        "wrong length is the caller's to check"
    );
    for first in [2u8, 3] {
        let k = ec(&[first; 33]).unwrap();
        assert_eq!(k.form, PointForm::Compressed);
        assert_eq!(k.point[0], first);
        assert_eq!(k.point.len(), 33);
    }
    assert_eq!(ec(&[4]).unwrap().point, [4]);
    // RFC 5480 2.2: any other first octet is rejected, the hybrid forms included.
    for first in [0u8, 1, 5, 6, 7, 8, 0x80, 0xff] {
        assert_eq!(
            kind(ec(&[first, 1, 2])),
            StructureKind::PointFormat,
            "{first:#x}"
        );
    }
    // A key of no octets, or with unused bits, is not a point.
    let empty = ec_spki(oids::SECP256R1, &[]);
    assert_eq!(
        kind(decode(&empty).ec_public_key()),
        StructureKind::KeyBitString
    );
    let unused = seq(&[&ec_alg(oids::SECP256R1), &tlv(3, &[1, 4, 0x80])]);
    assert_eq!(
        kind(decode(&unused).ec_public_key()),
        StructureKind::KeyBitString
    );
    // The offset of a bad marker is the offset of the point.
    let s = ec_spki(oids::SECP256R1, &[6, 9, 9]);
    assert_eq!(offset(decode(&s).ec_public_key()), s.len() - 3);
}

#[test]
fn ec_curves_are_named_or_kept_as_the_object_identifier() {
    let ec = |curve: &[u64]| {
        let s = ec_spki(curve, &[4, 1]);
        decode(l(s)).ec_public_key().unwrap().curve
    };
    assert_eq!(ec(oids::SECP256R1), Curve::Secp256r1);
    assert_eq!(ec(oids::SECP384R1), Curve::Secp384r1);
    assert_eq!(ec(oids::SECP521R1), Curve::Secp521r1);
    // secp192r1 (RFC 5480 2.1.1.1) became a named variant with the other twelve (`algorithms::ec_parameters_and_point`);
    // an identifier no RFC read here names is kept as the identifier.
    assert_eq!(ec(&[1, 2, 840, 10045, 3, 1, 1]), Curve::Secp192r1);
    let unnamed: &[u64] = &[1, 3, 132, 0, 99];
    assert_eq!(ec(unnamed), Curve::Unknown(oid_of(unnamed)));
    // An identifier that is a prefix or an extension of a known curve is unknown, not that curve.
    let longer: &[u64] = &[1, 3, 132, 0, 34, 1];
    assert_eq!(ec(longer), Curve::Unknown(oid_of(longer)));
    let shorter: &[u64] = &[1, 3, 132, 0];
    assert_eq!(ec(shorter), Curve::Unknown(oid_of(shorter)));
}

#[test]
fn the_curve_enum_covers_the_curves_of_the_table_and_names_them() {
    let table_curves: Vec<_> = oids::TABLE
        .iter()
        .filter(|k| matches!(k.name, "secp256r1" | "secp384r1" | "secp521r1"))
        .collect();
    assert_eq!(table_curves.len(), 3);
    for k in table_curves {
        let c = Curve::from_oid(oid_of(k.arcs));
        assert_eq!(c.name(), Some(k.name), "{}", k.name);
    }
    // Every other table entry is unknown, with no name.
    for k in oids::TABLE {
        if !k.name.starts_with("secp") {
            let c = Curve::from_oid(oid_of(k.arcs));
            assert_eq!(c.name(), None, "{}", k.name);
            assert_eq!(c, Curve::Unknown(oid_of(k.arcs)));
        }
    }
    assert_ne!(Curve::Secp256r1, Curve::Secp384r1);
    assert_ne!(Curve::Secp384r1, Curve::Secp521r1);
}

#[test]
fn ec_refuses_parameters_that_are_not_a_named_curve_and_other_algorithms() {
    let key = bits(0, &[4, 1, 2]);
    let with = |params: Option<&[u8]>| {
        let s = seq(&[&alg(oids::ID_EC_PUBLIC_KEY, params), &key]);
        decode(l(s)).ec_public_key()
    };
    assert!(with(Some(&oid(oids::SECP256R1))).is_ok());
    // RFC 5480 2.1.1: the parameters MUST always be present; implicitCurve (NULL) and specifiedCurve (a SEQUENCE)
    // MUST NOT be used.
    assert_eq!(kind(with(None)), StructureKind::KeyParameters);
    assert_eq!(kind(with(Some(&null()))), StructureKind::KeyParameters);
    assert_eq!(
        kind(with(Some(&seq(&[&int(1), &seq(&[]), &octets(&[1])])))),
        StructureKind::KeyParameters
    );
    assert_eq!(
        kind(with(Some(&octets(&[1])))),
        StructureKind::KeyParameters
    );
    // A constructed OBJECT IDENTIFIER tag is not an object identifier.
    assert_eq!(
        kind(with(Some(&tlv(0x26, &[])))),
        StructureKind::KeyParameters
    );
    // An object identifier whose contents are damaged is a DER error, not a curve.
    assert_eq!(
        der_class(with(Some(&tlv(6, &[0x80, 0x01])))),
        ErrorClass::NonMinimalSubidentifier
    );
    assert_eq!(der_class(with(Some(&tlv(6, &[])))), ErrorClass::BadContents);
    // The offset of absent parameters is the end of the AlgorithmIdentifier.
    let s = seq(&[&alg(oids::ID_EC_PUBLIC_KEY, None), &key]);
    assert_eq!(offset(decode(&s).ec_public_key()), 2 + 2 + 9);
    // Other algorithms.
    let rsa = rsa_spki(&rsa_key(&[0x00, 0xc1], &[3]));
    assert_eq!(
        kind(decode(&rsa).ec_public_key()),
        StructureKind::WrongKeyAlgorithm
    );
    let ed = seq(&[&alg(oids::ID_ED25519, None), &bits(0, &[7; 32])]);
    assert_eq!(
        kind(decode(&ed).ec_public_key()),
        StructureKind::WrongKeyAlgorithm
    );
}

#[test]
fn a_p521_point_and_the_certificate_path_read_the_same_way() {
    let mut point = vec![4u8];
    point.extend([0x11; 132]);
    let s = ec_spki(oids::SECP521R1, &point);
    let key = decode(&s).ec_public_key().unwrap();
    assert_eq!(key.curve, Curve::Secp521r1);
    assert_eq!(key.point, &point[..]);
    // Embedded in a certificate, the accessor gives the same key and its errors count from the SPKI.
    let cert = Cert {
        spki: s.clone(),
        ..Cert::default()
    }
    .build();
    let c = read(&cert).unwrap();
    assert_eq!(c.tbs.spki.ec_public_key().unwrap(), key);
    assert_eq!(c.tbs.spki.encoding, &s[..]);
}

/// RFC 7468 section 13, Figure 15, the base64 decoded once (120 octets): a `PUBLIC KEY` that is not inside any
/// certificate, an id-ecPublicKey with secp384r1 and an uncompressed point.
#[test]
fn rfc_7468_figure_15_public_key_reads_stand_alone() {
    let der = hex(
        "3076301006072a8648ce3d020106052b81040022036200049f52e5c0b37f2816104551fa1df20c4f37c4a89395ced2de90b72\
         1a76862efc70268c63cd4506562cf09f65ee4adcf8ce1a05e0866058db6be8625edb4958f2fbc9d944fb9506e143649f7128b\
         3c122641ca2f4356cc9fcbd79e8e1fbc017829",
    );
    assert_eq!(der.len(), 120);
    let spki = SubjectPublicKeyInfo::decode(&der).unwrap();
    assert_eq!(spki.encoding.len(), 120);
    assert!(oids::is(&spki.algorithm.oid, oids::ID_EC_PUBLIC_KEY));
    let key = spki.ec_public_key().unwrap();
    assert_eq!(key.curve, Curve::Secp384r1);
    assert_eq!(key.form, PointForm::Uncompressed);
    assert_eq!(key.point.len(), 97);
    assert_eq!(&key.point[..3], [0x04, 0x9f, 0x52]);
    assert_eq!(
        kind(spki.rsa_public_key()),
        StructureKind::WrongKeyAlgorithm
    );
}
