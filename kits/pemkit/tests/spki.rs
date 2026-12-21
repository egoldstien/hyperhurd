//! The stand-alone `SubjectPublicKeyInfo` container (`PUBLIC KEY`) and the bare `RSAPublicKey` (`RSA PUBLIC KEY`):
//! parse, write, and build from neutral parts (ROADMAP M7).

// Test code: narrowing casts on small test values and format arguments kept readable.
#![allow(clippy::pedantic)]

mod support;

use pemkit::key::Options;
use pemkit::label::Label;
use pemkit::oids::{self, CurveKind};
use pemkit::spki::{self, PublicKeyInfo, RsaPublic};
use pemkit::{Encoding, KeyError, pem};
use support::*;

fn info(text: &str) -> PublicKeyInfo {
    spki::parse_pem(text, Options::default()).unwrap()
}

/// The independent builder: an SPKI from parts.
fn spki_der(alg_oid: &[u8], params: Option<&[u8]>, key: &[u8]) -> Vec<u8> {
    let alg = match params {
        Some(p) => seq(&[&oid(alg_oid), p]),
        None => seq(&[&oid(alg_oid)]),
    };
    seq(&[&alg, &bits(key)])
}

fn der_parse(der: &[u8]) -> Result<PublicKeyInfo, KeyError> {
    spki::parse_der(der, Encoding::Der)
}

#[test]
fn a_subject_public_key_info_parses_and_writes() {
    // RFC 7468 Figure 15: id-ecPublicKey with secp384r1, and the writer reproduces the text byte for byte.
    let k = info(RFC7468_FIG15);
    assert_eq!(k.algorithm_oid, oids::EC_PUBLIC_KEY);
    assert_eq!(k.parameters, Some(oid(oids::SECP384R1)));
    assert_eq!(k.key_bits.len(), 97);
    assert_eq!(k.key_bits[0], 0x04);
    assert_eq!(spki::write_pem(&k).unwrap(), RFC7468_FIG15);
    assert_eq!(spki::write_der(&k).unwrap(), data_of(RFC7468_FIG15));
    assert_eq!(
        spki::write_der(&k).unwrap(),
        spki_der(
            oids::EC_PUBLIC_KEY,
            Some(&oid(oids::SECP384R1)),
            &k.key_bits
        )
    );

    // RFC 8410 §4¶7: an Ed25519 key, parameters absent, 32 key octets.
    let k = info(RFC8410_ED25519_PUBLIC);
    assert_eq!(k.algorithm_oid, oids::ID_ED25519);
    assert_eq!(k.parameters, None);
    assert_eq!(k.key_bits, unhex(RFC8410_PUBLIC));
    assert_eq!(spki::write_pem(&k).unwrap(), RFC8410_ED25519_PUBLIC);
}

#[test]
fn the_public_keys_openssl_wrote_round_trip_byte_for_byte() {
    // (text, algorithm, parameters, the key octets OpenSSL printed or the shape of them)
    let rsa = info(RSA_SPKI);
    assert_eq!(rsa.algorithm_oid, oids::RSA_ENCRYPTION);
    assert_eq!(rsa.parameters, Some(null()));
    let rsa_key = spki::parse_rsa_public(&rsa.key_bits, Encoding::Der).unwrap();
    assert_eq!(rsa_key.n, unhex(RSA_N));
    assert_eq!(rsa_key.e, [1, 0, 1]);

    for (text, curve, point) in [
        (P256_SPKI, OID_P256, P256_PUB),
        (P384_SPKI, OID_P384, P384_PUB),
        (P521_SPKI, OID_P521, P521_PUB),
    ] {
        let k = info(text);
        assert_eq!(k.algorithm_oid, oids::EC_PUBLIC_KEY);
        assert_eq!(k.parameters, Some(oid(curve)));
        assert_eq!(k.key_bits, unhex(point));
    }
    for (text, kind, key) in [
        (ED25519_SPKI, CurveKind::Ed25519, ED25519_PUB),
        (X25519_SPKI, CurveKind::X25519, X25519_PUB),
        (ED448_SPKI, CurveKind::Ed448, ED448_PUB),
        (X448_SPKI, CurveKind::X448, X448_PUB),
    ] {
        let k = info(text);
        assert_eq!(k.algorithm_oid, kind.oid());
        assert_eq!(k.parameters, None);
        assert_eq!(k.key_bits, unhex(key));
    }
    for text in [
        RSA_SPKI,
        P256_SPKI,
        P384_SPKI,
        P521_SPKI,
        ED25519_SPKI,
        X25519_SPKI,
        ED448_SPKI,
        X448_SPKI,
    ] {
        let k = info(text);
        assert_eq!(spki::write_pem(&k).unwrap(), text);
        assert_eq!(spki::write_der(&k).unwrap(), data_of(text));
        assert_eq!(
            spki::write_der(&k).unwrap(),
            spki_der(&k.algorithm_oid, k.parameters.as_deref(), &k.key_bits)
        );
    }
}

#[test]
fn public_keys_are_built_from_neutral_parts() {
    // RSA: the NULL parameters and the RSAPublicKey as the key bits.
    let rsa = RsaPublic {
        n: unhex(RSA_N),
        e: vec![1, 0, 1],
    };
    assert_eq!(
        spki::write_pem(&PublicKeyInfo::from_rsa(&rsa).unwrap()).unwrap(),
        RSA_SPKI
    );
    assert_eq!(spki::write_rsa_public_pem(&rsa).unwrap(), RSA_PK1_PUB);
    // Leading zeros in the numbers do not change the encoding.
    let padded = RsaPublic {
        n: [&[0u8, 0][..], &rsa.n].concat(),
        e: vec![0, 1, 0, 1],
    };
    assert_eq!(
        spki::write_rsa_public(&padded).unwrap(),
        spki::write_rsa_public(&rsa).unwrap()
    );
    // EC: the namedCurve as parameters and the ECPoint as the key bits.
    for (text, curve, point) in [
        (P256_SPKI, OID_P256, P256_PUB),
        (P384_SPKI, OID_P384, P384_PUB),
        (P521_SPKI, OID_P521, P521_PUB),
    ] {
        let k = PublicKeyInfo::from_ec(curve, &unhex(point)).unwrap();
        assert_eq!(spki::write_pem(&k).unwrap(), text);
    }
    // Ed25519, X25519, Ed448, X448: no parameters.
    for (text, kind, key) in [
        (ED25519_SPKI, CurveKind::Ed25519, ED25519_PUB),
        (X25519_SPKI, CurveKind::X25519, X25519_PUB),
        (ED448_SPKI, CurveKind::Ed448, ED448_PUB),
        (X448_SPKI, CurveKind::X448, X448_PUB),
    ] {
        let k = PublicKeyInfo::from_curve(kind, &unhex(key)).unwrap();
        assert_eq!(spki::write_pem(&k).unwrap(), text);
    }
    assert_eq!(
        spki::write_pem(
            &PublicKeyInfo::from_curve(CurveKind::Ed25519, &unhex(RFC8410_PUBLIC)).unwrap()
        )
        .unwrap(),
        RFC8410_ED25519_PUBLIC
    );

    // The builders refuse what cannot be that key.
    assert!(PublicKeyInfo::from_curve(CurveKind::Ed25519, &[1; 31]).is_err());
    assert!(PublicKeyInfo::from_curve(CurveKind::Ed25519, &[1; 33]).is_err());
    assert!(PublicKeyInfo::from_curve(CurveKind::Ed448, &[1; 56]).is_err());
    assert!(PublicKeyInfo::from_curve(CurveKind::X448, &[1; 57]).is_err());
    assert!(PublicKeyInfo::from_ec(OID_P256, &[]).is_err());
    assert!(PublicKeyInfo::from_ec(OID_P256, &[0x05, 1, 2]).is_err());
    assert!(PublicKeyInfo::from_ec(&[0x2a, 0x86], &[0x04, 1, 2]).is_err());
    assert!(PublicKeyInfo::from_ec(&[], &[0x04, 1, 2]).is_err());
    for point in [[0x02u8, 1], [0x03, 1], [0x04, 1]] {
        assert!(PublicKeyInfo::from_ec(OID_P256, &point).is_ok());
    }
    for bad in [
        RsaPublic {
            n: vec![],
            e: vec![3],
        },
        RsaPublic {
            n: vec![0, 0],
            e: vec![3],
        },
        RsaPublic {
            n: vec![5],
            e: vec![],
        },
        RsaPublic {
            n: vec![5],
            e: vec![0],
        },
    ] {
        assert!(PublicKeyInfo::from_rsa(&bad).is_err());
        assert!(spki::write_rsa_public(&bad).is_err());
        assert!(spki::write_rsa_public_pem(&bad).is_err());
    }
}

#[test]
fn any_algorithm_round_trips_with_keys_of_every_length_class() {
    // An algorithm this crate knows nothing about (neutral: no interpretation of the key bits), parameters of
    // several shapes, key lengths across the DER length forms.
    for params in [
        None,
        Some(null()),
        Some(tlv(0x0c, b"param")),
        Some(seq(&[&int(&[7])])),
    ] {
        for len in [1usize, 2, 126, 127, 128, 200, 255, 256, 257, 70_000] {
            let key: Vec<u8> = (0..len).map(|i| (i * 7 + 1) as u8).collect();
            let want = spki_der(OID_OTHER, params.as_deref(), &key);
            let got = der_parse(&want).unwrap();
            assert_eq!(got.algorithm_oid, OID_OTHER);
            assert_eq!(got.parameters, params);
            assert_eq!(got.key_bits, key);
            assert_eq!(spki::write_der(&got).unwrap(), want, "{len}");
            let text = spki::write_pem(&got).unwrap();
            assert_eq!(info(&text), got);
        }
    }
}

#[test]
fn spki_refusals() {
    let good = spki_der(OID_OTHER, None, &[1, 2, 3]);
    assert!(der_parse(&good).is_ok());
    let alg = seq(&[&oid(OID_OTHER)]);

    // Not a SEQUENCE, a SET, an empty SEQUENCE, one or three fields.
    assert!(der_parse(&[]).is_err());
    assert!(matches!(der_parse(&int(&[1])), Err(KeyError::Invalid(_))));
    assert!(der_parse(&tlv(0x31, &[alg.clone(), bits(&[1])].concat())).is_err());
    assert!(matches!(der_parse(&seq(&[])), Err(KeyError::Invalid(_))));
    assert!(matches!(
        der_parse(&seq(&[&alg])),
        Err(KeyError::Invalid(_))
    ));
    assert!(der_parse(&seq(&[&alg, &bits(&[1]), &bits(&[1])])).is_err());
    // Fields in the wrong order or of the wrong type.
    assert!(der_parse(&seq(&[&bits(&[1]), &alg])).is_err());
    assert!(der_parse(&seq(&[&alg, &octets(&[1, 2])])).is_err());
    assert!(der_parse(&seq(&[&oid(OID_OTHER), &bits(&[1])])).is_err());
    // The AlgorithmIdentifier: empty, an OID that is not one, three fields, the OID not first.
    assert!(der_parse(&seq(&[&seq(&[]), &bits(&[1])])).is_err());
    assert!(der_parse(&seq(&[&seq(&[&tlv(0x06, &[0x2a, 0x86])]), &bits(&[1])])).is_err());
    assert!(
        der_parse(&seq(&[
            &seq(&[&oid(OID_OTHER), &null(), &null()]),
            &bits(&[1])
        ]))
        .is_err()
    );
    assert!(der_parse(&seq(&[&seq(&[&null(), &oid(OID_OTHER)]), &bits(&[1])])).is_err());
    // The BIT STRING: unused bits, no octets at all, a non-zero unused count with data.
    for body in [&[1u8, 0x80][..], &[7, 0x80], &[0][..], &[][..]] {
        let der = seq(&[&alg, &tlv(0x03, body)]);
        assert!(
            matches!(
                der_parse(&der),
                Err(KeyError::Invalid(_) | KeyError::Der(_))
            ),
            "{body:02x?}"
        );
    }
    // Trailing octets and truncation are refused.
    let mut trailing = good.clone();
    trailing.push(0);
    assert!(der_parse(&trailing).is_err());
    for n in 0..good.len() {
        assert!(der_parse(&good[..n]).is_err(), "prefix {n}");
    }
    // A constructed BIT STRING is BER-only and unsupported even there.
    let constructed = seq(&[&alg, &tlv(0x23, &bits(&[1, 2]))]);
    assert!(der_parse(&constructed).is_err());
    assert!(matches!(
        spki::parse_der(&constructed, Encoding::Ber),
        Err(KeyError::Unsupported(_))
    ));
    // An indefinite length is BER only.
    let ber = indefinite(0x30, &[&alg, &bits(&[1, 2, 3])]);
    assert!(der_parse(&ber).is_err());
    let k = spki::parse_der(&ber, Encoding::Ber).unwrap();
    assert_eq!(k.key_bits, [1, 2, 3]);
    // ... and a block with such contents is read through the options.
    let text = pem::encode("PUBLIC KEY", &ber).unwrap();
    assert!(spki::parse_pem(&text, Options::default()).is_err());
    let opts = Options {
        encoding: Encoding::Ber,
        ..Options::default()
    };
    assert_eq!(spki::parse_pem(&text, opts).unwrap(), k);
}

#[test]
fn an_rsa_public_key_block_and_bundles_of_public_keys() {
    // The bare RSAPublicKey (RFC 8017 A.1.1) loads and is returned as the SPKI that holds it.
    let from_bare = info(RSA_PK1_PUB);
    assert_eq!(from_bare, info(RSA_SPKI));
    let bare = spki::parse_rsa_public(&data_of(RSA_PK1_PUB), Encoding::Der).unwrap();
    assert_eq!((bare.n, bare.e), (unhex(RSA_N), vec![1, 0, 1]));
    // Refusals of RSAPublicKey: wrong field count, zero, negative, not an INTEGER, a SET, trailing octets.
    let n = int(&unhex(RSA_N));
    let ok = seq(&[&n, &int(&[1, 0, 1])]);
    assert!(spki::parse_rsa_public(&ok, Encoding::Der).is_ok());
    for bad in [
        seq(&[&n]),
        seq(&[&n, &int(&[1]), &int(&[1])]),
        seq(&[&n, &int(&[0])]),
        seq(&[&int(&[0]), &int(&[3])]),
        seq(&[&n, &tlv(0x02, &[0xff])]),
        seq(&[&n, &octets(&[3])]),
        tlv(0x31, &[n.clone(), int(&[3])].concat()),
        [ok.clone(), vec![0]].concat(),
        seq(&[&n, &tlv(0x02, &[0, 0, 3])]),
    ] {
        assert!(
            spki::parse_rsa_public(&bad, Encoding::Der).is_err(),
            "{bad:02x?}"
        );
    }

    // An indefinite length is BER only, here too.
    let ber = indefinite(0x30, &[&n, &int(&[1, 0, 1])]);
    assert!(spki::parse_rsa_public(&ber, Encoding::Der).is_err());
    let k = spki::parse_rsa_public(&ber, Encoding::Ber).unwrap();
    assert_eq!((k.n, k.e), (unhex(RSA_N), vec![1, 0, 1]));

    // Bundles: the other blocks (certificate, private keys) are skipped, order is kept, public blocks of both
    // labels are read.
    let bundle = [
        RFC7468_FIG6,
        P256_PK8,
        P256_SPKI,
        RSA_PK1_PUB,
        RFC8410_ED25519_PUBLIC,
        RSA_PK1,
    ]
    .concat();
    let all = spki::parse_pem_all(&bundle, Options::default()).unwrap();
    assert_eq!(all.len(), 3);
    assert_eq!(all[0].algorithm_oid, oids::EC_PUBLIC_KEY);
    assert_eq!(all[1].algorithm_oid, oids::RSA_ENCRYPTION);
    assert_eq!(all[2].algorithm_oid, oids::ID_ED25519);
    assert_eq!(
        spki::parse_pem(&bundle, Options::default()).unwrap(),
        all[0]
    );
    // None: a private key alone is no public key.
    for text in [P256_PK8, RFC7468_FIG6, ""] {
        assert_eq!(
            spki::parse_pem(text, Options::default()).unwrap_err(),
            if text.is_empty() {
                KeyError::Pem(pemkit::PemError::NoBlock)
            } else {
                KeyError::NoPublicKey
            }
        );
        assert!(spki::parse_pem_all(text, Options::default()).is_err());
    }
    // A damaged public block is an error, not a skip.
    let damaged = RFC8410_ED25519_PUBLIC.replace("AyEA", "AyEB");
    assert!(spki::parse_pem(&damaged, Options::default()).is_err());
    // The error says what is missing.
    let msg = KeyError::NoPublicKey.to_string();
    assert!(
        msg.contains("public key") && !msg.contains("private"),
        "{msg}"
    );
    // Labels.
    assert_eq!(Label::of("PUBLIC KEY"), Label::PublicKey);
    assert_eq!(Label::of("RSA PUBLIC KEY"), Label::RsaPublicKey);
    assert_eq!(Label::RsaPublicKey.as_str(), Some("RSA PUBLIC KEY"));
    assert!(!Label::RsaPublicKey.is_private() && !Label::PublicKey.is_private());
    assert_eq!(Label::of("rsa public key"), Label::Other);
    assert_eq!(Label::of("EC PUBLIC KEY"), Label::Other);
    // The writers use those labels.
    let text = spki::write_pem(&info(RSA_SPKI)).unwrap();
    assert!(text.starts_with("-----BEGIN PUBLIC KEY-----\n"));
    assert!(RSA_PK1_PUB.starts_with("-----BEGIN RSA PUBLIC KEY-----\n"));
}

#[test]
fn spki_writers_refuse_what_cannot_be_encoded() {
    let good = PublicKeyInfo {
        algorithm_oid: OID_OTHER.to_vec(),
        parameters: Some(null()),
        key_bits: vec![1, 2, 3],
    };
    assert!(spki::write_der(&good).is_ok());
    let mut bad = good.clone();
    bad.key_bits.clear();
    assert!(matches!(spki::write_der(&bad), Err(KeyError::Invalid(_))));
    assert!(spki::write_pem(&bad).is_err());
    for oid_bytes in [vec![], vec![0x2a, 0x86], vec![0x80]] {
        let mut bad = good.clone();
        bad.algorithm_oid = oid_bytes;
        assert!(matches!(spki::write_der(&bad), Err(KeyError::Invalid(_))));
    }
    // The parameters element must be exactly one well formed element.
    for params in [
        vec![],
        vec![0x05],
        vec![0x05, 0x01],
        vec![0x05, 0x00, 0x00],
        vec![0x30, 0x05, 0x02],
        vec![0x05, 0x00, 0x05, 0x00],
    ] {
        let mut bad = good.clone();
        bad.parameters = Some(params.clone());
        assert!(
            matches!(spki::write_der(&bad), Err(KeyError::Invalid(_))),
            "{params:02x?}"
        );
    }
    // What the writer accepts parses back equal.
    let back = der_parse(&spki::write_der(&good).unwrap()).unwrap();
    assert_eq!(back, good);
}
