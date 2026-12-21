//! The public key of a certificate in the `sigverify` shape, and fingerprints and pins. x509kit reads the
//! certificate and splits the SPKI; what is tested here is what the adapter adds (the RSA key, the curve and the
//! on-curve check, the whole-octet rule) and the SHA-256 texts.

// Test code: narrowing casts on small test values and short names from the specifications.
#![allow(clippy::pedantic)]

mod support;

use support::*;
use tlskit::sigverify::PublicKeyMaterial;
use tlskit_pki::Error;
use tlskit_pki::spki::{self, Curve, PublicKey};

fn cert(pem: &str) -> Vec<u8> {
    der_of(pem)
}

fn b64(d: &[u8; 32]) -> String {
    spki::pin_text(d)
}

/// The key of a certificate given as PEM text.
fn key_of(der: &[u8]) -> PublicKey<'_> {
    spki::public_key_of_certificate(der).unwrap()
}

#[test]
fn fingerprints_match_openssl() {
    for (pem, fp, pin) in [
        (RSA_CRT, RSA_FP, RSA_PIN),
        (P256_CRT, P256_FP, P256_PIN),
        (P384_CRT, P384_FP, P384_PIN),
    ] {
        let der = cert(pem);
        assert_eq!(spki::colon_hex(&spki::fingerprint_sha256(&der)), fp);
        let spki_der = spki::spki_of_certificate(&der).unwrap();
        assert_eq!(b64(&spki::fingerprint_sha256(spki_der)), pin);
        assert_eq!(
            b64(&spki::spki_fingerprint_of_certificate(&der).unwrap()),
            pin
        );
    }
}

#[test]
fn the_spki_is_a_subslice_of_the_certificate() {
    let der = cert(RSA_CRT);
    let s = spki::spki_of_certificate(&der).unwrap();
    let off = s.as_ptr() as usize - der.as_ptr() as usize;
    assert!(off > 0 && off + s.len() <= der.len());
    assert_eq!(s[0], 0x30);
}

#[test]
fn rsa_modulus_and_exponent_match_openssl() {
    let der = cert(RSA_CRT);
    match key_of(&der) {
        PublicKey::Rsa { modulus, exponent } => {
            assert_eq!(modulus, unhex(RSA_N));
            assert_eq!(exponent, [0x01, 0x00, 0x01]);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(key_of(&der).describe(), "RSA 2048 bits");
}

#[test]
fn ec_points_match_openssl() {
    for (pem, curve, point, text) in [
        (P256_CRT, Curve::P256, P256_PUB, "EC P-256"),
        (P384_CRT, Curve::P384, P384_PUB, "EC P-384"),
    ] {
        let der = cert(pem);
        let k = key_of(&der);
        assert_eq!(
            k,
            PublicKey::Ec {
                curve,
                point: &unhex(point)
            }
        );
        assert_eq!(k.describe(), text);
        assert_eq!(k.material(), PublicKeyMaterial::Ec(&unhex(point)));
    }
}

#[test]
fn the_material_has_the_shape_sigverify_takes() {
    let der = cert(RSA_CRT);
    let n = unhex(RSA_N);
    assert_eq!(
        key_of(&der).material(),
        PublicKeyMaterial::Rsa {
            modulus: &n,
            exponent: &[1, 0, 1]
        }
    );
}

#[test]
fn rfc7468_figure_15_is_a_p384_key_on_the_curve() {
    // The public point is checked against the curve equation by tlskit, so this also validates the RFC
    // example against tlskit's P-384 constants. The `PUBLIC KEY` block is a bare SPKI, carried in a minimal
    // certificate (x509kit has no stand-alone SPKI reader; see docs/notes/tlskit-pki.md).
    let wrapped = cert_around(&der_of(RFC7468_FIG15));
    match key_of(&wrapped) {
        PublicKey::Ec {
            curve: Curve::P384,
            point,
        } => {
            assert_eq!(point.len(), 97);
            assert_eq!(point[0], 4);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_rfc7468_certificate_in_figure_16_has_a_p256_key() {
    let der = der_of(RFC7468_FIG16);
    assert!(matches!(
        key_of(&der),
        PublicKey::Ec {
            curve: Curve::P256,
            ..
        }
    ));
}

#[test]
fn a_certificate_key_verifies_a_signature_made_with_the_loaded_private_key() {
    // End to end through tlskit: PKCS#8 key -> signature -> verify with the SPKI of the certificate.
    use tlskit::auth::{ProtocolVersion, SignatureScheme};
    use tlskit::signer::EcdsaSigner;
    use tlskit::sigverify;
    use tlskit::tls13_server::Signer;
    use tlskit_pki::key::{self, PrivateKey};

    let content = b"the content a CertificateVerify would cover";
    let PrivateKey::P256(sk) = key::from_pem(P256_PK8).unwrap() else {
        panic!()
    };
    let mut signer = EcdsaSigner::p256(sk);
    let sig = signer.sign(content).unwrap();
    let der = cert(P256_CRT);
    sigverify::verify(
        SignatureScheme::ECDSA_SECP256R1_SHA256,
        &key_of(&der).material(),
        content,
        &sig,
        ProtocolVersion::Tls13,
    )
    .unwrap();
    // A different certificate's key refuses it.
    let other = cert(P384_CRT);
    assert!(
        sigverify::verify(
            SignatureScheme::ECDSA_SECP256R1_SHA256,
            &key_of(&other).material(),
            content,
            &sig,
            ProtocolVersion::Tls13
        )
        .is_err()
    );
}

/// Build an SPKI by hand: `30 len { 30 len { OID [params] } 03 len 00 key }`, and carry it in a certificate.
fn spki_of(alg: &[u8], params: Option<&[u8]>, key: &[u8]) -> Vec<u8> {
    let mut a = vec![0x06, alg.len() as u8];
    a.extend(alg);
    if let Some(p) = params {
        a.extend(p);
    }
    let mut body = vec![0x30, a.len() as u8];
    body.extend(a);
    body.extend(tlv(0x03, &[&[0x00], key].concat()));
    cert_around(&tlv(0x30, &body))
}

/// The arcs of the OIDs as DER contents, for building keys by hand.
const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

#[test]
fn refusals() {
    let p256_oid = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    let good = unhex(P256_PUB);
    let ok = spki_of(EC_PUBLIC_KEY, Some(&p256_oid), &good);
    assert!(spki::public_key_of_certificate(&ok).is_ok());
    // Another curve (secp224r1 = 1.3.132.0.33), compressed point, bad prefix, wrong length, off curve.
    let p224 = [0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x21];
    assert_eq!(
        spki::public_key_of_certificate(&spki_of(EC_PUBLIC_KEY, Some(&p224), &good)),
        Err(Error::Unsupported(
            "elliptic curve other than secp256r1, secp384r1 and secp521r1"
        ))
    );
    let mut compressed = good[..33].to_vec();
    compressed[0] = 2;
    assert_eq!(
        spki::public_key_of_certificate(&spki_of(EC_PUBLIC_KEY, Some(&p256_oid), &compressed)),
        Err(Error::Unsupported("compressed EC point"))
    );
    let mut bad_prefix = good.clone();
    bad_prefix[0] = 6; // the hybrid form RFC 5480 §2.2 forbids
    assert_eq!(
        spki::public_key_of_certificate(&spki_of(EC_PUBLIC_KEY, Some(&p256_oid), &bad_prefix)),
        Err(Error::Invalid("EC point must start with 04"))
    );
    assert_eq!(
        spki::public_key_of_certificate(&spki_of(EC_PUBLIC_KEY, Some(&p256_oid), &good[..64])),
        Err(Error::Invalid("EC point has the wrong length"))
    );
    let mut long = good.clone();
    long.push(0);
    assert_eq!(
        spki::public_key_of_certificate(&spki_of(EC_PUBLIC_KEY, Some(&p256_oid), &long)),
        Err(Error::Invalid("EC point has the wrong length"))
    );
    let mut off = good.clone();
    off[64] ^= 1;
    assert_eq!(
        spki::public_key_of_certificate(&spki_of(EC_PUBLIC_KEY, Some(&p256_oid), &off)),
        Err(Error::Invalid("EC point is not on the curve"))
    );
    // Missing parameters.
    assert!(matches!(
        spki::public_key_of_certificate(&spki_of(EC_PUBLIC_KEY, None, &good)),
        Err(Error::Invalid(_))
    ));
    // RSA without NULL parameters, and an unknown algorithm.
    let rsa_key = [0x30, 0x08, 0x02, 0x03, 0x00, 0xc1, 0x01, 0x02, 0x01, 0x03];
    assert!(
        spki::public_key_of_certificate(&spki_of(RSA_ENCRYPTION, Some(&[0x05, 0x00]), &rsa_key))
            .is_ok()
    );
    assert_eq!(
        spki::public_key_of_certificate(&spki_of(RSA_ENCRYPTION, None, &rsa_key)),
        Err(Error::Invalid("rsaEncryption parameters must be NULL"))
    );
    assert!(matches!(
        spki::public_key_of_certificate(&spki_of(&[0x2b, 0x65, 0x70], None, &[0u8; 32])),
        Err(Error::Unsupported(_))
    ));
    // RSAPublicKey: negative modulus, zero exponent, a third integer, a wrong tag, a SET instead of a SEQUENCE.
    let negative = [0x30, 0x06, 0x02, 0x01, 0xc1, 0x02, 0x01, 0x03];
    let rsa = |k: &[u8]| {
        spki::public_key_of_certificate(&spki_of(RSA_ENCRYPTION, Some(&[0x05, 0x00]), k))
            .map(|_| ())
    };
    assert_eq!(
        rsa(&negative),
        Err(Error::Invalid("RSA modulus or exponent is not positive"))
    );
    assert_eq!(
        rsa(&[0x30, 0x06, 0x02, 0x01, 0x23, 0x02, 0x01, 0x00]),
        Err(Error::Invalid("RSA modulus or exponent is not positive"))
    );
    assert_eq!(
        rsa(&[
            0x30, 0x09, 0x02, 0x01, 0x23, 0x02, 0x01, 0x03, 0x02, 0x01, 0x03
        ]),
        Err(Error::Invalid("RSAPublicKey needs two positive INTEGERs"))
    );
    assert_eq!(
        rsa(&[0x30, 0x06, 0x04, 0x01, 0x23, 0x02, 0x01, 0x03]),
        Err(Error::Invalid("RSAPublicKey needs two positive INTEGERs"))
    );
    assert_eq!(
        rsa(&[0x31, 0x06, 0x02, 0x01, 0x23, 0x02, 0x01, 0x03]),
        Err(Error::Invalid("RSAPublicKey needs two positive INTEGERs"))
    );
    assert!(matches!(
        rsa(&[0x30, 0x06, 0x02, 0x01, 0x23, 0x02, 0x01, 0x03, 0x00]),
        Err(Error::Der(_))
    ));
}

#[test]
fn an_exponent_with_a_sign_pad_is_returned_without_it() {
    // modulus 0x23, exponent 0x00C1 (the pad octet keeps it positive): both magnitudes are the bare octets.
    let key = [0x30, 0x07, 0x02, 0x01, 0x23, 0x02, 0x02, 0x00, 0xc1];
    let der = spki_of(RSA_ENCRYPTION, Some(&[0x05, 0x00]), &key);
    assert_eq!(
        spki::public_key_of_certificate(&der),
        Ok(PublicKey::Rsa {
            modulus: &[0x23],
            exponent: &[0xc1]
        })
    );
}

#[test]
fn a_key_bit_string_with_unused_bits_is_refused_by_name() {
    // Last data octet 0x80 with seven unused bits is a valid DER BIT STRING for the DER reader (the unused bits are
    // zero), so only this crate's whole-octet rule refuses it.
    let p256_oid = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    let mut carrier = spki_of(EC_PUBLIC_KEY, Some(&p256_oid), &[0x04, 0x80]);
    // The BIT STRING's unused-bit octet is the third octet from the end of the key, before the signature
    // BIT STRING of the carrier: find the key's `03 03 00 04 80` and set the 00 to 07.
    let needle = [0x03, 0x03, 0x00, 0x04, 0x80];
    let at = carrier.windows(5).position(|w| w == needle).unwrap() + 2;
    carrier[at] = 7;
    assert_eq!(
        spki::public_key_of_certificate(&carrier),
        Err(Error::Invalid(
            "subjectPublicKey is not a whole-octet BIT STRING"
        ))
    );
}

#[test]
fn a_public_key_block_is_read_without_a_certificate() {
    // The SPKI of each test certificate, read as a stand-alone `SubjectPublicKeyInfo`, gives the same key.
    for pem in [RSA_CRT, P256_CRT, P384_CRT] {
        let der = cert(pem);
        let spki_der = spki::spki_of_certificate(&der).unwrap();
        assert_eq!(
            spki::public_key_of_spki_der(spki_der).unwrap(),
            key_of(&der)
        );
    }
    // A stand-alone encoding is exactly one element: trailing octets, truncation and empty input are refused.
    let der = cert(P256_CRT);
    let good = spki::spki_of_certificate(&der).unwrap();
    let mut trailing = good.to_vec();
    trailing.push(0);
    assert!(matches!(
        spki::public_key_of_spki_der(&trailing),
        Err(Error::Certificate(_))
    ));
    assert!(matches!(
        spki::public_key_of_spki_der(&good[..good.len() - 1]),
        Err(Error::Certificate(_))
    ));
    assert!(matches!(
        spki::public_key_of_spki_der(&[]),
        Err(Error::Certificate(_))
    ));
    // The checks of `public_key` apply to this entry point too (off-curve point).
    let mut off = good.to_vec();
    let last = off.len() - 1;
    off[last] ^= 1;
    assert_eq!(
        spki::public_key_of_spki_der(&off),
        Err(Error::Invalid("EC point is not on the curve"))
    );
}

// ---- secp521r1 and id-RSASSA-PSS (branch clikeys, 2026-12-05) -------------------------------------------------

#[test]
fn a_p521_certificate_key_is_read_with_the_point_and_pin_openssl_printed() {
    let der = cert(P521_CRT);
    match key_of(&der) {
        PublicKey::Ec {
            curve: Curve::P521,
            point,
        } => assert_eq!(point, unhex(P521_PUB)),
        other => panic!("{other:?}"),
    }
    assert_eq!(key_of(&der).describe(), "EC P-521");
    assert!(matches!(
        key_of(&der).material(),
        PublicKeyMaterial::Ec(p) if p.len() == 133
    ));
    assert_eq!(spki::colon_hex(&spki::fingerprint_sha256(&der)), P521_FP);
    assert_eq!(
        b64(&spki::spki_fingerprint_of_certificate(&der).unwrap()),
        P521_PIN
    );
}

#[test]
fn p521_point_refusals() {
    let p521_oid = [0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23];
    let good = unhex(P521_PUB);
    assert!(
        spki::public_key_of_certificate(&spki_of(EC_PUBLIC_KEY, Some(&p521_oid), &good)).is_ok()
    );
    let mut off = good.clone();
    off[132] ^= 1;
    assert_eq!(
        spki::public_key_of_certificate(&spki_of(EC_PUBLIC_KEY, Some(&p521_oid), &off)),
        Err(Error::Invalid("EC point is not on the curve"))
    );
    // A P-384 sized point under the P-521 name.
    assert_eq!(
        spki::public_key_of_certificate(&spki_of(EC_PUBLIC_KEY, Some(&p521_oid), &unhex(P384_PUB))),
        Err(Error::Invalid("EC point has the wrong length"))
    );
    let mut compressed = good[..67].to_vec();
    compressed[0] = 3;
    assert_eq!(
        spki::public_key_of_certificate(&spki_of(EC_PUBLIC_KEY, Some(&p521_oid), &compressed)),
        Err(Error::Unsupported("compressed EC point"))
    );
}

#[test]
fn an_rsa_pss_certificate_key_is_read_with_the_modulus_and_the_hash_it_is_pinned_to() {
    for (pem, n, hash) in [
        (PSS_CRT, PSS_N, None),
        (PSS256_CRT, PSS256_N, Some(spki::PssHash::Sha256)),
        (PSS384_CRT, PSS384_N, Some(spki::PssHash::Sha384)),
    ] {
        let der = cert(pem);
        match key_of(&der) {
            PublicKey::RsaPss {
                modulus,
                exponent,
                hash: h,
            } => {
                assert_eq!(modulus, unhex(n));
                assert_eq!(exponent, [1, 0, 1]);
                assert_eq!(h, hash);
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(key_of(&der).describe(), "RSA-PSS 2048 bits");
        assert!(matches!(
            key_of(&der).material(),
            PublicKeyMaterial::Rsa { modulus, .. } if modulus == unhex(n)
        ));
    }
    // The same through a stand-alone `PUBLIC KEY` block.
    let pub_der = der_of(PSS256_PUB);
    assert!(matches!(
        spki::public_key_of_spki_der(&pub_der).unwrap(),
        PublicKey::RsaPss {
            hash: Some(spki::PssHash::Sha256),
            ..
        }
    ));
    assert!(matches!(
        spki::public_key_of_spki_der(&der_of(PSS256_SALT0_PUB)).unwrap(),
        PublicKey::RsaPss {
            hash: Some(spki::PssHash::Sha256),
            ..
        }
    ));
    // The summary names the key.
    assert_eq!(
        tlskit_pki::summary::summarize(&cert(PSS256_CRT))
            .unwrap()
            .public_key,
        "RSA-PSS 2048 bits"
    );
    assert_eq!(
        tlskit_pki::summary::summarize(&cert(P521_CRT))
            .unwrap()
            .public_key,
        "EC P-521"
    );
}

#[test]
fn rsa_pss_parameters_tls_cannot_honour_are_refused_in_the_public_key_too() {
    for (what, _, public) in BAD_PSS {
        let want = match what {
            "sha1" | "sha224" => "RSASSA-PSS key restricted to a hash with no rsa_pss_pss scheme",
            "mgf" => "RSASSA-PSS key whose MGF1 hash differs from its message hash",
            "salt" => "RSASSA-PSS key with a saltLength above the digest length",
            _ => unreachable!(),
        };
        assert_eq!(
            spki::public_key_of_spki_der(&der_of(public)),
            Err(Error::Unsupported(want)),
            "{what}"
        );
    }
    // Parameters that are not RSASSA-PSS-params at all: a NULL, then a context tag out of order.
    let der = der_of(PSS256_PUB);
    let params_at = der
        .windows(2)
        .position(|w| w == [0x30, 0x34])
        .expect("RSASSA-PSS-params follow the OID");
    let mut broken = der.clone();
    broken[params_at + 2] = 0xa5; // `[0]` becomes `[5]`
    assert_eq!(
        spki::public_key_of_spki_der(&broken),
        Err(Error::Invalid("RSASSA-PSS-params are malformed"))
    );
}

#[test]
fn a_key_admits_only_the_schemes_its_algorithm_identifier_allows() {
    use tlskit::auth::SignatureScheme as S;
    const RSAE: [u16; 3] = [0x0804, 0x0805, 0x0806];
    const PKCS1: [u16; 4] = [0x0401, 0x0501, 0x0601, 0x0201];
    const PSS: [u16; 3] = [0x0809, 0x080a, 0x080b];
    const ECDSA: [u16; 4] = [0x0403, 0x0503, 0x0603, 0x0203];
    let admits = |pem: &str, scheme: u16| key_of(&cert(pem)).admits_scheme(S(scheme));
    // rsaEncryption: rsae and PKCS#1 v1.5, never the pss_pss schemes (RFC 9846 section 4.3.3).
    for s in RSAE.into_iter().chain(PKCS1) {
        assert!(admits(RSA_CRT, s), "{s:#06x}");
    }
    for s in PSS.into_iter().chain(ECDSA) {
        assert!(!admits(RSA_CRT, s), "{s:#06x}");
    }
    // id-RSASSA-PSS without parameters: the three pss_pss schemes only.
    for s in PSS {
        assert!(admits(PSS_CRT, s), "{s:#06x}");
    }
    for s in RSAE.into_iter().chain(PKCS1).chain(ECDSA) {
        assert!(!admits(PSS_CRT, s), "{s:#06x}");
    }
    // id-RSASSA-PSS pinned to SHA-256 (or SHA-384): that hash's scheme only (RFC 4055 section 1.2).
    for (pem, only) in [(PSS256_CRT, 0x0809), (PSS384_CRT, 0x080a)] {
        for s in PSS.into_iter().chain(RSAE).chain(PKCS1) {
            assert_eq!(admits(pem, s), s == only, "{pem:.30} {s:#06x}");
        }
    }
    // EC keys: the ECDSA schemes (the curve and hash pairing is sigverify's decision), nothing RSA.
    for pem in [P256_CRT, P384_CRT, P521_CRT] {
        for s in ECDSA {
            assert!(admits(pem, s), "{s:#06x}");
        }
        for s in PSS.into_iter().chain(RSAE).chain(PKCS1) {
            assert!(!admits(pem, s), "{s:#06x}");
        }
    }
    // The pseudo-scheme of TLS 1.0 and 1.1 is an rsaEncryption signature and nothing else.
    assert!(admits(RSA_CRT, 0xFE01));
    assert!(!admits(PSS_CRT, 0xFE01) && !admits(P256_CRT, 0xFE01));
}

#[test]
fn a_p521_certificate_key_verifies_a_signature_made_with_the_loaded_private_key() {
    use tlskit::auth::ProtocolVersion;
    use tlskit::signer::EcdsaSigner;
    use tlskit::sigverify;
    use tlskit::tls13_server::Signer;
    use tlskit_pki::key::{self, PrivateKey};
    let PrivateKey::P521(sk) = key::from_pem(P521_PK8).unwrap() else {
        panic!()
    };
    let mut signer = EcdsaSigner::p521(sk);
    let content = b"the content a CertificateVerify would cover";
    let sig = signer.sign(content).unwrap();
    let der = cert(P521_CRT);
    for v in [ProtocolVersion::Tls13, ProtocolVersion::Tls12] {
        sigverify::verify(signer.scheme(), &key_of(&der).material(), content, &sig, v).unwrap();
    }
    // A different curve's certificate refuses it.
    let other = cert(P384_CRT);
    assert!(
        sigverify::verify(
            signer.scheme(),
            &key_of(&other).material(),
            content,
            &sig,
            ProtocolVersion::Tls13
        )
        .is_err()
    );
}

/// A deterministic `Random` for the PSS salt.
struct Counter(u8);

impl tlskit::tls::Random for Counter {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), tlskit::tls::RandomError> {
        for b in buf {
            self.0 = self.0.wrapping_add(1);
            *b = self.0;
        }
        Ok(())
    }
}

#[test]
fn an_rsa_pss_certificate_key_verifies_what_the_loaded_pss_key_signs_and_admits_its_scheme() {
    use tlskit::auth::ProtocolVersion;
    use tlskit::signer::RsaPssSigner;
    use tlskit::sigverify;
    use tlskit::tls13_server::Signer;
    use tlskit_pki::key::{self, PrivateKey};
    for (text, crt, hash) in [
        (PSS_PK8, PSS_CRT, None),
        (PSS256_PK8, PSS256_CRT, Some(key::PssHash::Sha256)),
        (PSS384_PK8, PSS384_CRT, Some(key::PssHash::Sha384)),
    ] {
        let PrivateKey::RsaPss { key: k, hash: h } = key::from_pem(text).unwrap() else {
            panic!()
        };
        assert_eq!(h, hash);
        let mut signer = RsaPssSigner::new_pss_pss(k, Box::new(Counter(0)));
        if let Some(h) = h {
            signer = signer.with_schemes(&[h.scheme()]).unwrap();
        }
        let content = b"CertificateVerify content";
        let scheme = signer.scheme();
        let sig = Signer::sign(&mut signer, content).unwrap();
        let der = cert(crt);
        let public = key_of(&der);
        assert!(public.admits_scheme(scheme));
        for v in [ProtocolVersion::Tls13, ProtocolVersion::Tls12] {
            sigverify::verify(scheme, &public.material(), content, &sig, v).unwrap();
        }
        assert!(
            sigverify::verify(
                scheme,
                &public.material(),
                b"other",
                &sig,
                ProtocolVersion::Tls13
            )
            .is_err()
        );
    }
}
