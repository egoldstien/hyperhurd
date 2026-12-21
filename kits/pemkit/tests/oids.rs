//! The OID constants against the arcs the RFCs print, encoded with berkit.

// Test code: narrowing casts on small test values and format arguments kept readable.
#![allow(clippy::pedantic)]

use berkit::oid::encode_object_identifier_u64;
use pemkit::oids::{self, CurveKind, NamedCurve};

fn encode(arcs: &[u64]) -> Vec<u8> {
    let mut out = [0u8; 32];
    let n = encode_object_identifier_u64(arcs, &mut out).unwrap();
    out[..n].to_vec()
}

#[test]
fn rfc_arcs_encode_to_the_constants() {
    // pkcs-1 = iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) 1 (RFC 8017 Appendix C¶10), whose DER the RFC
    // prints as 2A 86 48 86 F7 0D 01 01; rsaEncryption = { pkcs-1 1 } (RFC 8017 A.1¶3).
    assert_eq!(
        encode(&[1, 2, 840, 113_549, 1, 1]),
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01]
    );
    assert_eq!(encode(&[1, 2, 840, 113_549, 1, 1, 1]), oids::RSA_ENCRYPTION);
    // RFC 5480 §2.1.1¶2: ansi-X9-62(10045) keyType(2) 1.
    assert_eq!(encode(&[1, 2, 840, 10045, 2, 1]), oids::EC_PUBLIC_KEY);
    // §2.1.2¶3, ¶4: certicom(132) schemes(1) ecdh(12), ecmqv(13).
    assert_eq!(encode(&[1, 3, 132, 1, 12]), oids::EC_DH);
    assert_eq!(encode(&[1, 3, 132, 1, 13]), oids::EC_MQV);
    // §2.1.1.1: curves(3) prime(1) 1 and 7, and certicom(132) curve(0) 33, 34, 35.
    assert_eq!(encode(&[1, 2, 840, 10045, 3, 1, 1]), oids::SECP192R1);
    assert_eq!(encode(&[1, 3, 132, 0, 33]), oids::SECP224R1);
    assert_eq!(encode(&[1, 2, 840, 10045, 3, 1, 7]), oids::SECP256R1);
    assert_eq!(encode(&[1, 3, 132, 0, 34]), oids::SECP384R1);
    assert_eq!(encode(&[1, 3, 132, 0, 35]), oids::SECP521R1);
}

#[test]
fn constants_are_distinct() {
    let all = [
        oids::RSA_ENCRYPTION,
        oids::EC_PUBLIC_KEY,
        oids::EC_DH,
        oids::EC_MQV,
        oids::SECP192R1,
        oids::SECP224R1,
        oids::SECP256R1,
        oids::SECP384R1,
        oids::SECP521R1,
        oids::ID_X25519,
        oids::ID_X448,
        oids::ID_ED25519,
        oids::ID_ED448,
    ];
    for (i, a) in all.iter().enumerate() {
        for b in &all[i + 1..] {
            assert_ne!(a, b);
        }
    }
}

#[test]
fn dotted_text_and_named_curves() {
    assert_eq!(
        oids::dotted(oids::RSA_ENCRYPTION).as_deref(),
        Some("1.2.840.113549.1.1.1")
    );
    assert_eq!(
        oids::dotted(oids::SECP521R1).as_deref(),
        Some("1.3.132.0.35")
    );
    assert_eq!(oids::dotted(&[0x2a, 0x86]), None);
    for c in [
        NamedCurve::Secp192r1,
        NamedCurve::Secp224r1,
        NamedCurve::Secp256r1,
        NamedCurve::Secp384r1,
        NamedCurve::Secp521r1,
    ] {
        assert_eq!(NamedCurve::from_oid(c.oid()), Some(c));
    }
    assert_eq!(NamedCurve::from_oid(oids::EC_PUBLIC_KEY), None);
    // secp256k1 (RFC 7468 Figure 12) is not one of the five.
    assert_eq!(NamedCurve::from_oid(&[0x2b, 0x81, 0x04, 0x00, 0x0a]), None);
}

#[test]
fn rfc_8410_arcs_encode_to_the_constants() {
    // RFC 8410 §3¶10 and §9¶8, ¶9: id-edwards-curve-algs = { 1 3 101 }, then 110, 111, 112, 113.
    assert_eq!(encode(&[1, 3, 101]), [0x2b, 0x65]);
    assert_eq!(encode(&[1, 3, 101, 110]), oids::ID_X25519);
    assert_eq!(encode(&[1, 3, 101, 111]), oids::ID_X448);
    assert_eq!(encode(&[1, 3, 101, 112]), oids::ID_ED25519);
    assert_eq!(encode(&[1, 3, 101, 113]), oids::ID_ED448);
    assert_eq!(oids::dotted(oids::ID_ED448).as_deref(), Some("1.3.101.113"));
}

#[test]
fn curve_kinds_know_their_oids_lengths_and_names() {
    // (kind, OID, key octets: RFC 7748 §6.1¶2 and §6.2¶2 for X25519 and X448, RFC 8032 §5.1.5¶1 and §5.2.5¶1 for
    // Ed25519 and Ed448, name)
    let all = [
        (CurveKind::X25519, oids::ID_X25519, 32, "X25519"),
        (CurveKind::X448, oids::ID_X448, 56, "X448"),
        (CurveKind::Ed25519, oids::ID_ED25519, 32, "Ed25519"),
        (CurveKind::Ed448, oids::ID_ED448, 57, "Ed448"),
    ];
    for (kind, o, len, name) in all {
        assert_eq!(CurveKind::from_oid(o), Some(kind));
        assert_eq!(kind.oid(), o);
        assert_eq!(kind.private_len(), len);
        assert_eq!(kind.public_len(), len);
        assert_eq!(kind.name(), name);
    }
    for not in [
        &[0x2b, 0x65][..],
        &[0x2b, 0x65, 0x72],
        &[0x2b, 0x65, 0x6d],
        oids::EC_PUBLIC_KEY,
        oids::RSA_ENCRYPTION,
        &[],
    ] {
        assert_eq!(CurveKind::from_oid(not), None, "{not:02x?}");
    }
}
