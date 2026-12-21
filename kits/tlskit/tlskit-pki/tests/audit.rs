//! Tests added by the mutation audit of `tlskit-pki` (`docs/notes/audit-members.md`): each one kills a mutant that
//! the suites of `adapter.rs`, `key.rs`, `spki.rs`, `summary.rs` and `hostile.rs` let survive. The certificates here
//! are built by hand (a DER writer of a dozen lines) because the shapes needed, a malformed extension and a point off
//! the curve, cannot be had from a certificate authority.

// Test code: short names, small casts.
#![allow(clippy::pedantic)]

mod support;

use support::*;
use tlskit_pki::spki::{self, PublicKey};
use tlskit_pki::{Error, key, summary};

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    match body.len() {
        n if n < 0x80 => v.push(n as u8),
        n if n < 0x100 => v.extend([0x81, n as u8]),
        n => v.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    v.extend_from_slice(body);
    v
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.iter().flat_map(|p| p.iter().copied()).collect()
}

const OID_EC: &[u8] = &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_P256: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_P384: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
const OID_BC: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x13];
const OID_SAN: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x11];

/// An EC `SubjectPublicKeyInfo` with the given parameters and point.
fn ec_spki(params: &[u8], point: &[u8]) -> Vec<u8> {
    let alg = tlv(0x30, &cat(&[OID_EC, params]));
    let bits = tlv(0x03, &cat(&[&[0], point]));
    tlv(0x30, &cat(&[&alg, &bits]))
}

#[test]
fn a_named_curve_is_required_and_the_point_must_lie_on_it() {
    // id-ecPublicKey with NULL parameters: the EC message, not the RSA one.
    let bad = ec_spki(&[0x05, 0x00], &[4; 65]);
    assert_eq!(
        spki::public_key_of_spki_der(&bad),
        Err(Error::Invalid("id-ecPublicKey needs a namedCurve"))
    );
    // (1, 1) is on neither curve; the right length and the right form make the curve check the only one that fires.
    let mut p256 = vec![4];
    p256.extend([0u8; 31]);
    p256.push(1);
    p256.extend([0u8; 31]);
    p256.push(1);
    assert_eq!(
        spki::public_key_of_spki_der(&ec_spki(OID_P256, &p256)),
        Err(Error::Invalid("EC point is not on the curve"))
    );
    let mut p384 = vec![4];
    p384.extend([0u8; 47]);
    p384.push(1);
    p384.extend([0u8; 47]);
    p384.push(1);
    assert_eq!(
        spki::public_key_of_spki_der(&ec_spki(OID_P384, &p384)),
        Err(Error::Invalid("EC point is not on the curve"))
    );
    // The real points still pass under the same wrappers.
    assert!(spki::public_key_of_spki_der(&ec_spki(OID_P256, &unhex(P256_PUB))).is_ok());
    assert!(spki::public_key_of_spki_der(&ec_spki(OID_P384, &unhex(P384_PUB))).is_ok());
    // A point of the other curve's length is a length error, not a curve error.
    assert_eq!(
        spki::public_key_of_spki_der(&ec_spki(OID_P256, &unhex(P384_PUB))),
        Err(Error::Invalid("EC point has the wrong length"))
    );
    assert_eq!(
        spki::public_key_of_spki_der(&ec_spki(OID_P384, &unhex(P256_PUB))),
        Err(Error::Invalid("EC point has the wrong length"))
    );
}

#[test]
fn an_rsa_modulus_with_no_octets_has_no_bits() {
    let k = PublicKey::Rsa {
        modulus: &[],
        exponent: &[],
    };
    assert_eq!(k.describe(), "RSA 0 bits");
    let k = PublicKey::Rsa {
        modulus: &[0x01],
        exponent: &[3],
    };
    assert_eq!(k.describe(), "RSA 1 bits");
    let k = PublicKey::Rsa {
        modulus: &[0x80, 0x00],
        exponent: &[3],
    };
    assert_eq!(k.describe(), "RSA 16 bits");
}

#[test]
fn a_private_key_of_another_algorithm_is_unsupported_not_rejected() {
    // PKCS #8 of an Ed25519 key: version 0, id-Ed25519 (no parameters), a 32-octet CurvePrivateKey.
    let mut der = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    der.extend([7u8; 32]);
    assert_eq!(
        key::from_pkcs8_der(&der).unwrap_err(),
        Error::Unsupported("private key kind this adapter does not know")
    );
    // An algorithm pemkit has no name for (1.2.3.4): the other arm, with its own words.
    let other = [
        0x30, 0x10, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2a, 0x03, 0x04, 0x04, 0x04, 0x04,
        0x02, 0xaa, 0xbb,
    ];
    assert_eq!(
        key::from_pkcs8_der(&other).unwrap_err(),
        Error::Unsupported("private key algorithm other than RSA and EC")
    );
}

#[test]
fn every_error_says_which_layer_refused() {
    let pem = tlskit_pki::pem::parse_one("-----BEGIN X-----\n!!!!\n-----END X-----\n").unwrap_err();
    assert!(Error::Pem(pem).to_string().starts_with("PEM: "));
    let der = match key::from_pkcs8_der(&[0x30]) {
        Err(Error::Der(e)) => e,
        other => panic!("{other:?}"),
    };
    assert!(Error::Der(der).to_string().starts_with("DER: "));
    let cert = match summary::summarize(&[0x30, 0x00]) {
        Err(e @ Error::Certificate(_)) => e,
        other => panic!("{other:?}"),
    };
    assert!(cert.to_string().starts_with("certificate: "));
    assert_eq!(Error::Invalid("x").to_string(), "invalid structure: x");
    assert_eq!(Error::Unsupported("y").to_string(), "unsupported: y");
    assert_eq!(
        Error::EncryptedKey.to_string(),
        "the private key is encrypted; decrypt it first"
    );
    assert_eq!(
        Error::KeyRejected.to_string(),
        "the key material was refused"
    );
}

#[test]
fn a_key_error_keeps_its_layer_when_it_crosses_the_adapter() {
    // A PEM whose body is not base64: the PEM layer's error, as such.
    let r = key::from_pem("-----BEGIN PRIVATE KEY-----\n!!!!\n-----END PRIVATE KEY-----\n");
    assert!(matches!(r, Err(Error::Pem(_))), "{r:?}");
    // A PEM with no private key in it at all.
    let r = key::from_pem(P256_CRT);
    assert_eq!(
        r.unwrap_err(),
        Error::Invalid("no private key block in the PEM text")
    );
    let r = key::from_pem(P256_ENC);
    assert_eq!(r.unwrap_err(), Error::EncryptedKey);
}

// ---------------------------------------------------------------------------------------------------------------
// Hand-built certificates

fn name() -> Vec<u8> {
    let atv = tlv(
        0x30,
        &cat(&[&[0x06, 0x03, 0x55, 0x04, 0x03], &tlv(0x0c, b"a")]),
    );
    tlv(0x30, &tlv(0x31, &atv))
}

fn extension(oid: &[u8], value: &[u8]) -> Vec<u8> {
    tlv(0x30, &cat(&[oid, &tlv(0x04, value)]))
}

/// A certificate with a P-256 key and these extension encodings (already whole `Extension` SEQUENCEs).
fn cert_with(exts: &[Vec<u8>]) -> Vec<u8> {
    let sigalg = tlv(
        0x30,
        &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02],
    );
    let time = tlv(0x17, b"250101000000Z");
    let validity = tlv(0x30, &cat(&[&time, &time]));
    let spki = ec_spki(OID_P256, &unhex(P256_PUB));
    let ext_list = if exts.is_empty() {
        Vec::new()
    } else {
        tlv(
            0xa3,
            &tlv(
                0x30,
                &exts.iter().flat_map(|e| e.clone()).collect::<Vec<_>>(),
            ),
        )
    };
    let tbs = tlv(
        0x30,
        &cat(&[
            &[0xa0, 0x03, 0x02, 0x01, 0x02],
            &[0x02, 0x01, 0x01],
            &sigalg,
            &name(),
            &validity,
            &name(),
            &spki,
            &ext_list,
        ]),
    );
    tlv(0x30, &cat(&[&tbs, &sigalg, &[0x03, 0x02, 0x00, 0x00]]))
}

#[test]
fn the_hand_built_certificate_is_a_good_baseline() {
    let der = cert_with(&[]);
    let s = summary::summarize(&der).unwrap();
    assert!(s.warnings.is_empty(), "{:?}", s.warnings);
    assert_eq!(s.public_key, "EC P-256");
    assert_eq!(s.version, Some(3));
}

#[test]
fn a_malformed_basic_constraints_is_a_warning_and_no_constraint() {
    // The value is an OCTET STRING where a SEQUENCE belongs.
    let der = cert_with(&[extension(OID_BC, &[0x04, 0x00])]);
    let s = summary::summarize(&der).unwrap();
    assert_eq!(s.warnings, vec!["basicConstraints is malformed"]);
    assert_eq!(s.basic_constraints, None);
    // A well-formed one next to a bad SAN: each decides for itself.
    let der = cert_with(&[
        extension(OID_BC, &[0x30, 0x03, 0x01, 0x01, 0xff]),
        extension(OID_SAN, &[0x04, 0x00]),
    ]);
    let s = summary::summarize(&der).unwrap();
    assert_eq!(s.warnings, vec!["subjectAltName is malformed"]);
    assert_eq!(s.basic_constraints.map(|b| b.ca), Some(true));
}

#[test]
fn an_extension_that_is_not_an_extension_is_a_warning_and_the_rest_are_read() {
    // An Extension SEQUENCE holding only its OID, then a good one.
    let broken = tlv(0x30, OID_SAN);
    let der = cert_with(&[broken, extension(OID_BC, &[0x30, 0x03, 0x01, 0x01, 0xff])]);
    let s = summary::summarize(&der).unwrap();
    assert_eq!(
        s.warnings,
        vec!["an extension is not well formed DER and was skipped"]
    );
    assert_eq!(s.basic_constraints.map(|b| b.ca), Some(true));
    assert!(
        s.to_string()
            .contains("warning:     an extension is not well formed DER and was skipped")
    );
}
