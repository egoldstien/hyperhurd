//! Private keys: PKCS #8, PKCS #1 and SEC1 into neutral structs; refusals; BER on request; bundles.

// Test code: narrowing casts on small test values and format arguments kept readable.
#![allow(clippy::pedantic)]

mod support;

use pemkit::key::{self, Options};
use pemkit::pem::{self, Mode};
use pemkit::{EcPrivate, Encoding, KeyError, PemError, PrivateKey, RsaPrivate};
use support::*;

fn rsa(k: PrivateKey) -> RsaPrivate {
    match k {
        PrivateKey::Rsa(r) => r,
        other => panic!("{other:?}"),
    }
}

fn ec(k: PrivateKey) -> EcPrivate {
    match k {
        PrivateKey::Ec(e) => e,
        other => panic!("{other:?}"),
    }
}

fn der_err(data: &[u8]) -> KeyError {
    key::parse_pkcs8(data, Encoding::Der).unwrap_err()
}

#[test]
fn rsa_loads_from_pkcs8_and_pkcs1_with_the_numbers_openssl_printed() {
    for text in [RSA_PK8, RSA_PK1] {
        let k = rsa(key::parse_pem(text, Options::default()).unwrap());
        assert_eq!(k.modulus_bits(), 512);
        assert_eq!(k.n, unhex(RSA_N));
        assert_eq!(k.e, [1, 0, 1]);
        assert_eq!(k.d, unhex(RSA_D));
        assert_eq!(k.p, unhex(RSA_P));
        assert_eq!(k.q, unhex(RSA_Q));
        assert_eq!(k.dp, unhex(RSA_DP));
        assert_eq!(k.dq, unhex(RSA_DQ));
        assert_eq!(k.qinv, unhex(RSA_QINV));
    }
}

#[test]
fn ec_keys_load_from_pkcs8_and_sec1_with_the_scalar_openssl_printed() {
    for (pk8, sec1, curve, scalar, public) in [
        (P256_PK8, P256_SEC1, OID_P256, P256_PRIV, P256_PUB),
        (P384_PK8, P384_SEC1, OID_P384, P384_PRIV, P384_PUB),
        (P521_PK8, P521_SEC1, OID_P521, P521_PRIV, P521_PUB),
    ] {
        for text in [pk8, sec1] {
            let k = ec(key::parse_pem(text, Options::default()).unwrap());
            assert_eq!(k.curve_oid, curve);
            assert_eq!(k.scalar, unhex(scalar));
            assert_eq!(k.public.as_deref(), Some(unhex(public).as_slice()));
        }
    }
    // The 521-bit scalar keeps its leading zero octet: 66 octets, as ceiling(521/8) says (RFC 5915 §3¶4).
    assert_eq!(
        ec(key::parse_pem(P521_PK8, Options::default()).unwrap())
            .scalar
            .len(),
        66
    );
}

#[test]
fn rfc7468_figure_12_is_a_secp256k1_pkcs8_key() {
    // Curve in the AlgorithmIdentifier only (RFC 5915 §1¶4 a), publicKey inside the ECPrivateKey.
    let k = ec(key::parse_pem(RFC7468_FIG12, Options::default()).unwrap());
    assert_eq!(k.curve_oid, [0x2b, 0x81, 0x04, 0x00, 0x0a]);
    assert_eq!(pemkit::oids::NamedCurve::from_oid(&k.curve_oid), None);
    assert_eq!(&k.scalar[..4], [0x55, 0xc0, 0x7f, 0x50]);
    assert_eq!(k.scalar.len(), 32);
    let p = k.public.clone().unwrap();
    assert_eq!((p.len(), p[0]), (65, 4));
}

#[test]
fn encrypted_keys_are_refused_by_name() {
    let o = Options::default();
    for text in [RFC7468_FIG13, P256_ENC, P256_LEGACY_ENC] {
        assert_eq!(
            key::parse_pem(text, o).unwrap_err(),
            KeyError::Encrypted,
            "{text}"
        );
        assert_eq!(
            key::parse_pem_all(text, o).unwrap_err(),
            KeyError::Encrypted
        );
    }
    // The DER of an EncryptedPrivateKeyInfo handed to the PKCS #8 loader.
    let d = data_of(RFC7468_FIG13);
    assert_eq!(
        key::parse_pkcs8(&d, Encoding::Der).unwrap_err(),
        KeyError::Encrypted
    );
    assert_eq!(
        key::parse_pkcs8(&d, Encoding::Ber).unwrap_err(),
        KeyError::Encrypted
    );
    // A legacy header that does not say ENCRYPTED stays a PEM error.
    let plain_header =
        "-----BEGIN EC PRIVATE KEY-----\nFoo: bar\n\nQUJD\n-----END EC PRIVATE KEY-----\n";
    assert_eq!(
        key::parse_pem(plain_header, o).unwrap_err(),
        KeyError::Pem(PemError::EncapsulatedHeader)
    );
    // An encrypted block anywhere in a bundle is an error, not skipped.
    let bundle = format!("{P256_SEC1}{RFC7468_FIG13}");
    assert_eq!(
        key::parse_pem_all(&bundle, o).unwrap_err(),
        KeyError::Encrypted
    );
    // ... but parse_pem stops at the first key.
    assert!(key::parse_pem(&bundle, o).is_ok());
}

#[test]
fn bundles_skip_other_blocks_and_find_every_key() {
    let o = Options::default();
    let bundle = format!("{RFC7468_FIG6}{P256_PK8}{RFC7468_FIG15}{RSA_PK1}");
    assert!(matches!(
        key::parse_pem(&bundle, o).unwrap(),
        PrivateKey::Ec(_)
    ));
    let all = key::parse_pem_all(&bundle, o).unwrap();
    assert_eq!(all.len(), 2);
    assert!(matches!(all[0], PrivateKey::Ec(_)) && matches!(all[1], PrivateKey::Rsa(_)));
    assert_eq!(
        key::parse_pem(RFC7468_FIG6, o).unwrap_err(),
        KeyError::NoKey
    );
    assert_eq!(
        key::parse_pem_all(RFC7468_FIG15, o).unwrap_err(),
        KeyError::NoKey
    );
    assert_eq!(
        key::parse_pem("nothing", o).unwrap_err(),
        KeyError::Pem(PemError::NoBlock)
    );
    // Text between blocks: strict refuses it, lenient reads on.
    let noisy = format!("{P256_PK8}# keep this\n{RSA_PK1}");
    assert_eq!(
        key::parse_pem_all(&noisy, o).unwrap_err(),
        KeyError::Pem(PemError::Garbage)
    );
    let lenient = Options {
        pem: Mode::Lenient,
        ..Options::default()
    };
    assert_eq!(key::parse_pem_all(&noisy, lenient).unwrap().len(), 2);
}

#[test]
fn labels_select_the_loader() {
    // A PKCS #1 body under the PRIVATE KEY label is not a PrivateKeyInfo, and the reverse.
    let pk1 = data_of(RSA_PK1);
    let wrong = pem::encode("PRIVATE KEY", &pk1).unwrap();
    assert!(matches!(
        key::parse_pem(&wrong, Options::default()),
        Err(KeyError::Invalid(_))
    ));
    let pk8 = data_of(RSA_PK8);
    let wrong = pem::encode("RSA PRIVATE KEY", &pk8).unwrap();
    assert!(matches!(
        key::parse_pem(&wrong, Options::default()),
        Err(KeyError::Invalid(_))
    ));
}

#[test]
fn other_algorithms_come_back_as_pieces() {
    let inner = [0xde, 0xad, 0xbe, 0xef];
    let alg = seq(&[&oid(OID_OTHER)]);
    let k = key::parse_pkcs8(&pkcs8_der(0, &alg, &inner, &[]), Encoding::Der).unwrap();
    let PrivateKey::Other(o) = k else { panic!() };
    assert_eq!(o.algorithm_oid, OID_OTHER);
    assert_eq!(o.parameters, None);
    assert_eq!(o.private_key, inner);
    assert_eq!(o.public_key, None);
    // With parameters and a version 1 publicKey [1].
    let alg = seq(&[&oid(OID_OTHER), &tlv(0x0c, b"hi")]);
    let public = tlv(0x81, &[0, 9, 9, 9]);
    let k = key::parse_pkcs8(&pkcs8_der(1, &alg, &inner, &public), Encoding::Der).unwrap();
    let PrivateKey::Other(o) = k else { panic!() };
    assert_eq!(o.parameters.as_deref(), Some(tlv(0x0c, b"hi").as_slice()));
    assert_eq!(o.public_key.as_deref(), Some([9, 9, 9].as_slice()));
}

#[test]
fn pkcs8_refusals() {
    let ec_inner = ec_der(1, &[7; 32], None, None);
    let rsa_inner = rsa_der(0, &RSA_NUMS);
    let good = pkcs8_der(0, &alg_rsa(), &rsa_inner, &[]);
    assert!(key::parse_pkcs8(&good, Encoding::Der).is_ok());

    // Not a SEQUENCE, empty, trailing octets.
    assert!(matches!(der_err(&octets(&[1])), KeyError::Invalid(_)));
    assert!(matches!(der_err(&seq(&[])), KeyError::Invalid(_)));
    let mut trailing = good.clone();
    trailing.push(0);
    assert!(matches!(der_err(&trailing), KeyError::Der(_)));
    // Version 2 is not defined; version 0 may not carry a publicKey; fields after the key must be [0] then [1].
    assert!(matches!(
        der_err(&pkcs8_der(2, &alg_rsa(), &rsa_inner, &[])),
        KeyError::Unsupported(_)
    ));
    assert!(matches!(
        der_err(&pkcs8_der(0, &alg_rsa(), &rsa_inner, &tlv(0x81, &[0, 1]))),
        KeyError::Invalid(_)
    ));
    assert!(matches!(
        der_err(&pkcs8_der(1, &alg_rsa(), &rsa_inner, &tlv(0x82, &[0, 1]))),
        KeyError::Invalid(_)
    ));
    let two_public = [tlv(0x81, &[0, 1]), tlv(0x81, &[0, 1])].concat();
    assert!(matches!(
        der_err(&pkcs8_der(1, &alg_rsa(), &rsa_inner, &two_public)),
        KeyError::Invalid(_)
    ));
    // Attributes [0] then a publicKey [1] are accepted in version 1, in the other order not.
    let attr = tlv(0xa0, &[]);
    let pubk = tlv(0x81, &[0, 1]);
    assert!(
        key::parse_pkcs8(
            &pkcs8_der(
                1,
                &alg_rsa(),
                &rsa_inner,
                &[attr.clone(), pubk.clone()].concat()
            ),
            Encoding::Der
        )
        .is_ok()
    );
    assert!(matches!(
        der_err(&pkcs8_der(
            1,
            &alg_rsa(),
            &rsa_inner,
            &[pubk, attr].concat()
        )),
        KeyError::Invalid(_)
    ));
    // A publicKey with unused bits is refused.
    assert!(matches!(
        der_err(&pkcs8_der(
            1,
            &alg_rsa(),
            &rsa_inner,
            &tlv(0x81, &[3, 0xf8])
        )),
        KeyError::Invalid(_)
    ));
    // RSA parameters must be NULL; EC needs a namedCurve.
    assert!(matches!(
        der_err(&pkcs8_der(0, &seq(&[&oid(OID_RSA)]), &rsa_inner, &[])),
        KeyError::Invalid(_)
    ));
    assert!(matches!(
        der_err(&pkcs8_der(
            0,
            &seq(&[&oid(OID_RSA), &oid(OID_P256)]),
            &rsa_inner,
            &[]
        )),
        KeyError::Invalid(_)
    ));
    assert!(matches!(
        der_err(&pkcs8_der(0, &seq(&[&oid(OID_EC)]), &ec_inner, &[])),
        KeyError::Invalid(_)
    ));
    assert!(matches!(
        der_err(&pkcs8_der(
            0,
            &seq(&[&oid(OID_EC), &null()]),
            &ec_inner,
            &[]
        )),
        KeyError::Unsupported(_)
    ));
    assert!(matches!(
        der_err(&pkcs8_der(
            0,
            &seq(&[&oid(OID_EC), &seq(&[])]),
            &ec_inner,
            &[]
        )),
        KeyError::Unsupported(_)
    ));
    // AlgorithmIdentifier shapes.
    assert!(matches!(
        der_err(&pkcs8_der(0, &seq(&[]), &rsa_inner, &[])),
        KeyError::Invalid(_)
    ));
    assert!(matches!(
        der_err(&pkcs8_der(
            0,
            &seq(&[&oid(OID_RSA), &null(), &null()]),
            &rsa_inner,
            &[]
        )),
        KeyError::Invalid(_)
    ));
    assert!(matches!(
        der_err(&pkcs8_der(0, &null(), &rsa_inner, &[])),
        KeyError::Invalid(_)
    ));
    // privateKey must be an OCTET STRING; a v1 key with a bad inner structure is the inner loader's error.
    let not_octets = seq(&[&int(&[0]), &alg_rsa(), &int(&[1])]);
    assert!(matches!(der_err(&not_octets), KeyError::Invalid(_)));
    assert!(matches!(
        der_err(&pkcs8_der(0, &alg_rsa(), &octets(&[1]), &[])),
        KeyError::Invalid(_)
    ));
    // A negative version.
    let neg = seq(&[&tlv(0x02, &[0xff]), &alg_rsa(), &octets(&rsa_inner)]);
    assert!(matches!(der_err(&neg), KeyError::Invalid(_)));
}

#[test]
fn rsa_pkcs1_refusals() {
    let load = |d: &[u8]| key::parse_rsa_pkcs1(d, Encoding::Der);
    assert!(load(&rsa_der(0, &RSA_NUMS)).is_ok());
    // Multi-prime (version 1) is unsupported; any other version is invalid.
    assert!(matches!(
        load(&rsa_der(1, &RSA_NUMS)),
        Err(KeyError::Unsupported(_))
    ));
    assert!(matches!(
        load(&rsa_der(2, &RSA_NUMS)),
        Err(KeyError::Invalid(_))
    ));
    // Seven and nine numbers.
    assert!(matches!(
        load(&rsa_der(0, &RSA_NUMS[..7])),
        Err(KeyError::Invalid(_))
    ));
    let mut nine = RSA_NUMS.to_vec();
    nine.push(&[5]);
    assert!(matches!(
        load(&rsa_der(0, &nine)),
        Err(KeyError::Invalid(_))
    ));
    // A zero field, in each position.
    for at in 0..8 {
        let mut n = RSA_NUMS;
        n[at] = &[0];
        assert!(
            matches!(load(&rsa_der(0, &n)), Err(KeyError::Invalid(_))),
            "field {at}"
        );
    }
    // A negative INTEGER, a non-minimal INTEGER, a non-INTEGER.
    let mut parts = vec![
        int(&[0]),
        tlv(0x02, &[0x80]),
        int(&[1]),
        int(&[2]),
        int(&[3]),
        int(&[4]),
        int(&[5]),
        int(&[6]),
        int(&[7]),
    ];
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    assert!(matches!(load(&seq(&refs)), Err(KeyError::Invalid(_))));
    parts[1] = tlv(0x02, &[0x00, 0x01]);
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    assert!(matches!(load(&seq(&refs)), Err(KeyError::Der(_))));
    parts[1] = octets(&[1]);
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    assert!(matches!(load(&seq(&refs)), Err(KeyError::Invalid(_))));
    // Empty, not a SEQUENCE, trailing data.
    assert!(matches!(load(&seq(&[])), Err(KeyError::Invalid(_))));
    assert!(matches!(load(&int(&[0])), Err(KeyError::Invalid(_))));
    let mut t = rsa_der(0, &RSA_NUMS);
    t.push(0);
    assert!(matches!(load(&t), Err(KeyError::Der(_))));
}

#[test]
fn sec1_refusals() {
    let load = |d: &[u8], hint| key::parse_ec_sec1(d, Encoding::Der, hint);
    let scalar = [9u8; 32];
    let point = [&[4u8][..], &[1u8; 64]].concat();
    // Curve from the key, from the hint, from both when they agree.
    assert!(load(&ec_der(1, &scalar, Some(OID_P256), None), None).is_ok());
    assert!(load(&ec_der(1, &scalar, None, None), Some(OID_P256)).is_ok());
    assert!(load(&ec_der(1, &scalar, Some(OID_P256), None), Some(OID_P256)).is_ok());
    // No curve; conflicting curves.
    assert!(matches!(
        load(&ec_der(1, &scalar, None, None), None),
        Err(KeyError::Invalid(_))
    ));
    assert!(matches!(
        load(&ec_der(1, &scalar, Some(OID_P256), None), Some(OID_P384)),
        Err(KeyError::Invalid(_))
    ));
    // Version must be 1; an empty scalar.
    assert!(matches!(
        load(&ec_der(2, &scalar, Some(OID_P256), None), None),
        Err(KeyError::Invalid(_))
    ));
    assert!(matches!(
        load(&ec_der(0, &scalar, Some(OID_P256), None), None),
        Err(KeyError::Invalid(_))
    ));
    assert!(matches!(
        load(&ec_der(1, &[], Some(OID_P256), None), None),
        Err(KeyError::Invalid(_))
    ));
    // The public key: first octet 02, 03, 04 (RFC 5480 §2.2¶5), whole octets.
    for first in [2u8, 3, 4] {
        let p = [&[first][..], &[1u8; 32]].concat();
        assert!(
            load(&ec_der(1, &scalar, Some(OID_P256), Some(&p)), None).is_ok(),
            "{first}"
        );
    }
    for first in [0u8, 1, 5, 6, 7, 0xff] {
        let p = [&[first][..], &[1u8; 64]].concat();
        assert!(
            matches!(
                load(&ec_der(1, &scalar, Some(OID_P256), Some(&p)), None),
                Err(KeyError::Invalid(_))
            ),
            "{first}"
        );
    }
    let unused = seq(&[
        &int(&[1]),
        &octets(&scalar),
        &tlv(0xa1, &tlv(0x03, &[3, 0x04, 0xf8])),
    ]);
    assert!(matches!(
        load(&unused, Some(OID_P256)),
        Err(KeyError::Invalid(_))
    ));
    let empty_bits = seq(&[&int(&[1]), &octets(&scalar), &tlv(0xa1, &tlv(0x03, &[0]))]);
    assert!(matches!(
        load(&empty_bits, Some(OID_P256)),
        Err(KeyError::Invalid(_))
    ));
    // Parameters other than a namedCurve; an EXPLICIT tag with two children or none.
    let null_params = seq(&[&int(&[1]), &octets(&scalar), &tlv(0xa0, &null())]);
    assert!(matches!(
        load(&null_params, None),
        Err(KeyError::Unsupported(_))
    ));
    let two = seq(&[
        &int(&[1]),
        &octets(&scalar),
        &tlv(0xa0, &[oid(OID_P256), oid(OID_P256)].concat()),
    ]);
    assert!(matches!(load(&two, None), Err(KeyError::Invalid(_))));
    let none = seq(&[&int(&[1]), &octets(&scalar), &tlv(0xa0, &[])]);
    assert!(matches!(load(&none, None), Err(KeyError::Invalid(_))));
    // Duplicate or misplaced fields, an unknown field.
    let dup = seq(&[
        &int(&[1]),
        &octets(&scalar),
        &tlv(0xa0, &oid(OID_P256)),
        &tlv(0xa0, &oid(OID_P256)),
    ]);
    assert!(matches!(load(&dup, None), Err(KeyError::Invalid(_))));
    let swapped = seq(&[
        &int(&[1]),
        &octets(&scalar),
        &tlv(0xa1, &bits(&point)),
        &tlv(0xa0, &oid(OID_P256)),
    ]);
    assert!(matches!(load(&swapped, None), Err(KeyError::Invalid(_))));
    let unknown = seq(&[&int(&[1]), &octets(&scalar), &tlv(0xa2, &[])]);
    assert!(matches!(
        load(&unknown, Some(OID_P256)),
        Err(KeyError::Invalid(_))
    ));
    // A privateKey that is not an OCTET STRING; a curve that is not an OID.
    let not_octets = seq(&[&int(&[1]), &int(&[7])]);
    assert!(matches!(
        load(&not_octets, Some(OID_P256)),
        Err(KeyError::Invalid(_))
    ));
    let bad_oid = seq(&[
        &int(&[1]),
        &octets(&scalar),
        &tlv(0xa0, &tlv(0x06, &[0x2a, 0x86])),
    ]);
    assert!(matches!(load(&bad_oid, None), Err(KeyError::Der(_))));
}

// ---- BER (RFC 5958 §2¶1: a receiver MUST support BER; strict DER is this crate's default) ----

fn ber_variants() -> Vec<(&'static str, Vec<u8>)> {
    let inner = rsa_der(0, &RSA_NUMS);
    let alg = alg_rsa();
    let version = int(&[0]);
    // Indefinite length on the outer SEQUENCE.
    let outer = indefinite(0x30, &[&version, &alg, &octets(&inner)]);
    // Indefinite length on the AlgorithmIdentifier as well.
    let alg_ind = indefinite(0x30, &[&oid(OID_RSA), &null()]);
    let both = indefinite(0x30, &[&version, &alg_ind, &octets(&inner)]);
    // A constructed privateKey OCTET STRING in two segments, one of them itself constructed.
    let (a, b) = inner.split_at(7);
    let seg = tlv(0x24, &[octets(&b[..3]), octets(&b[3..])].concat());
    let constructed = seq(&[&version, &alg, &tlv(0x24, &[octets(a), seg].concat())]);
    // Indefinite constructed OCTET STRING.
    let ind_octets = seq(&[&version, &alg, &indefinite(0x24, &[&octets(a), &octets(b)])]);
    // A long-form length where the short form would do (non-minimal): BER only.
    let mut long = vec![0x30, 0x82, 0x00];
    let body = [version.clone(), alg.clone(), octets(&inner)].concat();
    long.push(body.len() as u8);
    long.extend_from_slice(&body);
    vec![
        ("indefinite outer", outer),
        ("indefinite outer and algorithm", both),
        ("constructed privateKey", constructed),
        ("indefinite constructed privateKey", ind_octets),
        ("non-minimal length", long),
    ]
}

#[test]
fn ber_is_refused_by_default_and_read_on_request() {
    let want = key::parse_pkcs8(
        &pkcs8_der(0, &alg_rsa(), &rsa_der(0, &RSA_NUMS), &[]),
        Encoding::Der,
    )
    .unwrap();
    let want = rsa(want);
    for (name, der) in ber_variants() {
        assert!(
            matches!(
                key::parse_pkcs8(&der, Encoding::Der),
                Err(KeyError::Der(_) | KeyError::Invalid(_))
            ),
            "{name}: DER must refuse"
        );
        let got =
            rsa(key::parse_pkcs8(&der, Encoding::Ber).unwrap_or_else(|e| panic!("{name}: {e}")));
        assert_eq!(
            (&got.n, &got.d, &got.qinv),
            (&want.n, &want.d, &want.qinv),
            "{name}"
        );
    }
}

#[test]
fn ber_ec_keys_and_pem_through_options() {
    let scalar = [0x42u8; 32];
    let params = tlv(0xa0, &oid(OID_P256));
    let ind = indefinite(0x30, &[&int(&[1]), &octets(&scalar), &params]);
    assert!(key::parse_ec_sec1(&ind, Encoding::Der, None).is_err());
    let k = key::parse_ec_sec1(&ind, Encoding::Ber, None).unwrap();
    assert_eq!(
        (k.curve_oid.as_slice(), k.scalar.as_slice()),
        (OID_P256, scalar.as_slice())
    );
    // The same through PEM and Options.
    let text = pem::encode("EC PRIVATE KEY", &ind).unwrap();
    assert!(key::parse_pem(&text, Options::default()).is_err());
    let ber = Options {
        encoding: Encoding::Ber,
        ..Options::default()
    };
    assert!(key::parse_pem(&text, ber).is_ok());
}

#[test]
fn ber_does_not_loosen_what_berkit_refuses_in_both_modes() {
    // A non-minimal INTEGER is refused in BER too (berkit's policy), and so is a constructed BIT STRING publicKey.
    let mut nums = RSA_NUMS.to_vec();
    nums[1] = &[1];
    let mut parts = vec![int(&[0])];
    parts.push(tlv(0x02, &[0x00, 0x01]));
    parts.extend(nums[2..].iter().map(|n| int(n)));
    parts.push(int(&[1]));
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    assert!(matches!(
        key::parse_rsa_pkcs1(&seq(&refs), Encoding::Ber),
        Err(KeyError::Der(_))
    ));
    let constructed_public = tlv(0xa1, &tlv(0x23, &bits(&[4, 1, 2])));
    let ec = seq(&[
        &int(&[1]),
        &octets(&[1; 32]),
        &tlv(0xa0, &oid(OID_P256)),
        &constructed_public,
    ]);
    assert!(matches!(
        key::parse_ec_sec1(&ec, Encoding::Ber, None),
        Err(KeyError::Unsupported(_))
    ));
    // A constructed OCTET STRING nested beyond the bound, and a segment that is not an OCTET STRING.
    let mut deep = octets(&[1]);
    for _ in 0..12 {
        deep = tlv(0x24, &deep);
    }
    let k = seq(&[&int(&[0]), &alg_rsa(), &deep]);
    assert!(matches!(
        key::parse_pkcs8(&k, Encoding::Ber),
        Err(KeyError::Unsupported(_))
    ));
    let bad_segment = seq(&[&int(&[0]), &alg_rsa(), &tlv(0x24, &int(&[1]))]);
    assert!(matches!(
        key::parse_pkcs8(&bad_segment, Encoding::Ber),
        Err(KeyError::Invalid(_))
    ));
}

#[test]
fn attributes_may_appear_once_and_a_v1_public_key_may_not_be_empty() {
    let rsa_inner = rsa_der(0, &RSA_NUMS);
    let attr = tlv(0xa0, &[]);
    // A second attributes field is refused.
    let two_attrs = [attr.clone(), attr.clone()].concat();
    assert!(matches!(
        der_err(&pkcs8_der(1, &alg_rsa(), &rsa_inner, &two_attrs)),
        KeyError::Invalid(_)
    ));
    // A version 1 publicKey whose BIT STRING has no data octets.
    assert!(matches!(
        der_err(&pkcs8_der(1, &alg_rsa(), &rsa_inner, &tlv(0x81, &[0]))),
        KeyError::Invalid(_)
    ));
}

#[test]
fn the_nesting_bound_is_thirty_two_levels() {
    // A SEQUENCE nested n deep: up to 32 levels berkit reads it and the loader finds a wrong structure; one more
    // level is berkit's limit error. (der::LIMITS, policy.)
    let nest = |n: usize| {
        let mut d = seq(&[]);
        for _ in 1..n {
            d = seq(&[&d]);
        }
        d
    };
    for load in [
        |d: &[u8]| key::parse_rsa_pkcs1(d, Encoding::Der).map(drop),
        |d: &[u8]| key::parse_pkcs8(d, Encoding::Der).map(drop),
    ] {
        assert!(matches!(load(&nest(31)), Err(KeyError::Invalid(_))));
        assert!(matches!(load(&nest(32)), Err(KeyError::Invalid(_))));
        assert!(matches!(load(&nest(33)), Err(KeyError::Der(_))));
    }
}

#[test]
fn modulus_bits_counts_from_the_top_bit() {
    let with_n = |n: &[u8]| RsaPrivate {
        n: n.to_vec(),
        e: vec![],
        d: vec![],
        p: vec![],
        q: vec![],
        dp: vec![],
        dq: vec![],
        qinv: vec![],
    };
    assert_eq!(with_n(&[]).modulus_bits(), 0);
    assert_eq!(with_n(&[0, 0]).modulus_bits(), 0);
    assert_eq!(with_n(&[0x01]).modulus_bits(), 1);
    assert_eq!(with_n(&[0x01, 0x00]).modulus_bits(), 9);
    assert_eq!(with_n(&[0x00, 0x7f]).modulus_bits(), 7);
    assert_eq!(with_n(&[0x80]).modulus_bits(), 8);
    assert_eq!(with_n(&[0x00, 0x00, 0x03, 0xff]).modulus_bits(), 10);
}
