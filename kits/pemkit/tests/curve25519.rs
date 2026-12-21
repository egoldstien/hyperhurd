//! Ed25519, Ed448, X25519 and X448 private keys (RFC 8410) as `CurvePrivate`: the published vectors of RFC 8410
//! §10.3, the files OpenSSL wrote, the refusals and the writer.

// Test code: narrowing casts on small test values and format arguments kept readable.
#![allow(clippy::pedantic)]

mod support;

use pemkit::key::{self, Options};
use pemkit::oids::{self, CurveKind};
use pemkit::pem;
use pemkit::{CurvePrivate, Encoding, KeyError, PrivateKey, write};
use support::*;

fn curve(text: &str) -> CurvePrivate {
    match key::parse_pem(text, Options::default()).unwrap() {
        PrivateKey::Curve(c) => c,
        other => panic!("not a curve key: {other:?}"),
    }
}

/// `CurvePrivateKey` wrapped in the `privateKey` OCTET STRING, as RFC 8410 §7¶5 says.
fn wrapped(key: &[u8]) -> Vec<u8> {
    octets(&octets(key))
}

/// A PKCS 8 package of an RFC 8410 algorithm built by the test, version 0 or (with a public key) 1.
fn package(oid_contents: &[u8], key: &[u8], public: Option<&[u8]>) -> Vec<u8> {
    let alg = seq(&[&oid(oid_contents)]);
    let tail = public.map(|p| tlv(0x81, &[&[0u8][..], p].concat()));
    let version = u8::from(public.is_some());
    seq(&[
        &int(&[version]),
        &alg,
        &wrapped(key),
        &tail.unwrap_or_default(),
    ])
}

fn parse(der: &[u8]) -> Result<PrivateKey, KeyError> {
    key::parse_pkcs8(der, Encoding::Der)
}

#[test]
fn edwards_and_montgomery_keys_load_and_write() {
    // RFC 8410 §10.3¶2 and ¶6: the key, no public key, version 0, and the writer reproduces the text byte for byte.
    let k = curve(RFC8410_ED25519);
    assert_eq!(k.kind, CurveKind::Ed25519);
    assert_eq!(k.private_key, unhex(RFC8410_PRIVATE));
    assert_eq!(k.public_key, None);
    let text = write::pkcs8_pem(&PrivateKey::Curve(k)).unwrap();
    assert_eq!(text, RFC8410_ED25519);

    // §10.3¶8, ¶9: version 1, an attribute (skipped), and the public key.
    let k = curve(RFC8410_ED25519_WITH_PUBLIC);
    assert_eq!(k.kind, CurveKind::Ed25519);
    assert_eq!(k.private_key, unhex(RFC8410_PRIVATE));
    assert_eq!(k.public_key, Some(unhex(RFC8410_PUBLIC)));
    // The writer drops the attribute (no struct field holds it) and keeps the rest: the RFC's bytes without the
    // `[0]` element at offsets 48 to 80 of its dump, the outer length reduced by that element's 33 octets.
    let rfc = data_of(RFC8410_ED25519_WITH_PUBLIC);
    assert_eq!((rfc[0], rfc[1]), (0x30, 0x72));
    assert_eq!((rfc[48], rfc[49]), (0xa0, 31));
    assert_eq!((rfc[81], rfc[82]), (0x81, 33));
    let mut want = vec![0x30, 0x72 - 33];
    want.extend_from_slice(&rfc[2..48]);
    want.extend_from_slice(&rfc[81..]);
    let written = write::pkcs8(&PrivateKey::Curve(k)).unwrap();
    assert_eq!(written.expose(), want);
    // An independent builder agrees, and the result parses back to the same key.
    assert_eq!(
        want,
        package(
            oids::ID_ED25519,
            &unhex(RFC8410_PRIVATE),
            Some(&unhex(RFC8410_PUBLIC))
        )
    );
    let PrivateKey::Curve(back) = parse(&want).unwrap() else {
        panic!()
    };
    assert_eq!(back.public_key, Some(unhex(RFC8410_PUBLIC)));
}

#[test]
fn the_files_openssl_wrote_load_and_are_written_back_byte_for_byte() {
    let cases = [
        (ED25519_PK8, CurveKind::Ed25519, ED25519_PRIV, 32),
        (X25519_PK8, CurveKind::X25519, X25519_PRIV, 32),
        (ED448_PK8, CurveKind::Ed448, ED448_PRIV, 57),
        (X448_PK8, CurveKind::X448, X448_PRIV, 56),
    ];
    for (text, kind, want, len) in cases {
        let k = curve(text);
        assert_eq!(k.kind, kind, "{text}");
        assert_eq!(k.private_key, unhex(want), "{kind:?}");
        assert_eq!(k.private_key.len(), len);
        assert_eq!(k.public_key, None);
        // PEM text and DER, both byte for byte.
        assert_eq!(
            write::pkcs8_pem(&PrivateKey::Curve(k.clone())).unwrap(),
            text,
            "{kind:?}"
        );
        assert_eq!(
            write::pkcs8(&PrivateKey::Curve(k)).unwrap().expose(),
            data_of(text),
            "{kind:?}"
        );
        // The same package through the independent builder.
        assert_eq!(
            data_of(text),
            package(kind.oid(), &unhex(want), None),
            "{kind:?}"
        );
    }
}

#[test]
fn a_public_key_makes_version_one_and_round_trips() {
    // The public keys OpenSSL printed for the same private keys.
    for (text, kind, public) in [
        (ED25519_PK8, CurveKind::Ed25519, ED25519_PUB),
        (X25519_PK8, CurveKind::X25519, X25519_PUB),
        (ED448_PK8, CurveKind::Ed448, ED448_PUB),
        (X448_PK8, CurveKind::X448, X448_PUB),
    ] {
        let mut k = curve(text);
        k.public_key = Some(unhex(public));
        let der = write::pkcs8(&PrivateKey::Curve(k.clone())).unwrap();
        assert_eq!(
            der.expose(),
            package(kind.oid(), &k.private_key, Some(&unhex(public))),
            "{kind:?}"
        );
        // Version 1 is the first INTEGER's value, right after the outer header.
        let body = &der.expose()[2..];
        let body = if der.expose()[1] & 0x80 != 0 {
            &der.expose()[2 + usize::from(der.expose()[1] & 0x7f)..]
        } else {
            body
        };
        assert_eq!(&body[..3], &[0x02, 0x01, 0x01]);
        let PrivateKey::Curve(back) = parse(der.expose()).unwrap() else {
            panic!()
        };
        assert_eq!(back.kind, kind);
        assert_eq!(back.private_key, k.private_key);
        assert_eq!(back.public_key, Some(unhex(public)));
    }
}

#[test]
fn the_curve_algorithms_are_told_apart_by_oid_and_other_oids_stay_other() {
    let key32 = [7u8; 32];
    for (o, kind) in [
        (oids::ID_ED25519, CurveKind::Ed25519),
        (oids::ID_X25519, CurveKind::X25519),
    ] {
        let PrivateKey::Curve(c) = parse(&package(o, &key32, None)).unwrap() else {
            panic!()
        };
        assert_eq!(c.kind, kind);
    }
    // 1.3.101.114 is next to the four and is not one of them.
    let PrivateKey::Other(o) = parse(&package(&[0x2b, 0x65, 0x72], &key32, None)).unwrap() else {
        panic!()
    };
    assert_eq!(o.algorithm_oid, [0x2b, 0x65, 0x72]);
    // An RFC 8410 OID is never an `Other`.
    for text in [ED25519_PK8, X25519_PK8, ED448_PK8, X448_PK8] {
        assert!(matches!(
            key::parse_pem(text, Options::default()),
            Ok(PrivateKey::Curve(_))
        ));
    }
}

#[test]
fn curve_keys_are_refused_when_malformed() {
    let k25 = [7u8; 32];
    let good = package(oids::ID_ED25519, &k25, None);
    assert!(parse(&good).is_ok());

    // RFC 8410 §3¶7: the parameters MUST be absent (NULL and anything else are refused).
    for params in [null(), tlv(0x0c, b"x"), oid(oids::ID_ED25519)] {
        let alg = seq(&[&oid(oids::ID_ED25519), &params]);
        let der = seq(&[&int(&[0]), &alg, &wrapped(&k25)]);
        assert!(
            matches!(parse(&der), Err(KeyError::Invalid(_))),
            "{params:02x?}"
        );
    }

    // The key length is the algorithm's: 32, 56, 32 and 57 (and one more or fewer is refused).
    for (o, len) in [
        (oids::ID_ED25519, 32usize),
        (oids::ID_X448, 56),
        (oids::ID_X25519, 32),
        (oids::ID_ED448, 57),
    ] {
        assert!(parse(&package(o, &vec![1; len], None)).is_ok(), "{len}");
        for bad in [0, 1, len - 1, len + 1, 2 * len] {
            assert!(
                matches!(
                    parse(&package(o, &vec![1; bad], None)),
                    Err(KeyError::Invalid(_))
                ),
                "{o:02x?} {bad}"
            );
        }
        // The public key too.
        assert!(parse(&package(o, &vec![1; len], Some(&vec![2; len]))).is_ok());
        for bad in [1, len - 1, len + 1] {
            let r = parse(&package(o, &vec![1; len], Some(&vec![2; bad])));
            assert!(
                matches!(r, Err(KeyError::Invalid(_))),
                "{o:02x?} public {bad}"
            );
        }
    }
    // Ed448's 57 is not X448's 56: the lengths are not interchangeable.
    assert!(parse(&package(oids::ID_ED448, &[1; 56], None)).is_err());
    assert!(parse(&package(oids::ID_X448, &[1; 57], None)).is_err());

    // The privateKey must hold a CurvePrivateKey OCTET STRING: not the bare key, not an INTEGER, not a pair, no
    // trailing octets after it.
    let alg = seq(&[&oid(oids::ID_ED25519)]);
    let bare = seq(&[&int(&[0]), &alg, &octets(&[0x30; 32])]);
    assert!(matches!(
        parse(&bare),
        Err(KeyError::Der(_) | KeyError::Invalid(_))
    ));
    let integer = seq(&[&int(&[0]), &alg, &octets(&int(&[5]))]);
    assert!(matches!(parse(&integer), Err(KeyError::Invalid(_))));
    let trailing = seq(&[&int(&[0]), &alg, &octets(&[octets(&k25), vec![0]].concat())]);
    assert!(parse(&trailing).is_err());
    let two = seq(&[
        &int(&[0]),
        &alg,
        &octets(&[octets(&k25), octets(&k25)].concat()),
    ]);
    assert!(parse(&two).is_err());
    let empty = seq(&[&int(&[0]), &alg, &octets(&[])]);
    assert!(parse(&empty).is_err());

    // The publicKey is a BIT STRING of whole octets, and only in version 1.
    let unused = seq(&[
        &int(&[1]),
        &alg,
        &wrapped(&k25),
        &tlv(0x81, &[&[1u8][..], &[2u8; 32]].concat()),
    ]);
    assert!(matches!(parse(&unused), Err(KeyError::Invalid(_))));
    let v0_public = seq(&[
        &int(&[0]),
        &alg,
        &wrapped(&k25),
        &tlv(0x81, &[&[0u8][..], &[2u8; 32]].concat()),
    ]);
    assert!(matches!(parse(&v0_public), Err(KeyError::Invalid(_))));
    let v2 = seq(&[&int(&[2]), &alg, &wrapped(&k25)]);
    assert!(matches!(parse(&v2), Err(KeyError::Unsupported(_))));
}

#[test]
fn ber_reads_a_constructed_wrapper_and_der_does_not() {
    let k25 = [9u8; 32];
    let alg = seq(&[&oid(oids::ID_X25519)]);
    // The privateKey OCTET STRING as a constructed, indefinite-length string holding the CurvePrivateKey.
    let outer = indefinite(0x24, &[&octets(&octets(&k25))]);
    let der = seq(&[&int(&[0]), &alg, &outer]);
    assert!(key::parse_pkcs8(&der, Encoding::Der).is_err());
    let PrivateKey::Curve(c) = key::parse_pkcs8(&der, Encoding::Ber).unwrap() else {
        panic!()
    };
    assert_eq!(c.kind, CurveKind::X25519);
    assert_eq!(c.private_key, k25);
    // The CurvePrivateKey itself constructed (BER only) inside a primitive wrapper.
    let inner = indefinite(0x24, &[&octets(&k25[..16]), &octets(&k25[16..])]);
    let der = seq(&[&int(&[0]), &alg, &octets(&inner)]);
    assert!(key::parse_pkcs8(&der, Encoding::Der).is_err());
    let PrivateKey::Curve(c) = key::parse_pkcs8(&der, Encoding::Ber).unwrap() else {
        panic!()
    };
    assert_eq!(c.private_key, k25);
    // The CurvePrivateKey with a non-minimal length (`04 81 20 ...`): BER reads it, DER refuses it.
    let non_minimal = [&[0x04u8, 0x81, 0x20][..], &k25].concat();
    let der_nm = seq(&[&int(&[0]), &alg, &octets(&non_minimal)]);
    assert!(key::parse_pkcs8(&der_nm, Encoding::Der).is_err());
    let PrivateKey::Curve(c) = key::parse_pkcs8(&der_nm, Encoding::Ber).unwrap() else {
        panic!()
    };
    assert_eq!(c.private_key, k25);
    // Through PEM options.
    let text = pem::encode("PRIVATE KEY", &der).unwrap();
    assert!(key::parse_pem(&text, Options::default()).is_err());
    let opts = Options {
        encoding: Encoding::Ber,
        ..Options::default()
    };
    assert!(matches!(
        key::parse_pem(&text, opts),
        Ok(PrivateKey::Curve(_))
    ));
}

#[test]
fn curve_keys_in_a_bundle_are_found_in_order() {
    let bundle = [ED25519_PK8, P256_PK8, X448_PK8, RFC8410_ED25519].concat();
    let keys = key::parse_pem_all(&bundle, Options::default()).unwrap();
    let kinds: Vec<_> = keys
        .iter()
        .map(|k| match k {
            PrivateKey::Curve(c) => format!("{:?}", c.kind),
            PrivateKey::Ec(_) => "ec".into(),
            _ => "?".into(),
        })
        .collect();
    assert_eq!(kinds, ["Ed25519", "ec", "X448", "Ed25519"]);
}

#[test]
fn curve_writers_refuse_what_cannot_be_encoded() {
    let make = |kind: CurveKind, priv_len: usize, pub_len: Option<usize>| CurvePrivate {
        kind,
        private_key: vec![3; priv_len],
        public_key: pub_len.map(|n| vec![4; n]),
    };
    for kind in [
        CurveKind::Ed25519,
        CurveKind::X25519,
        CurveKind::Ed448,
        CurveKind::X448,
    ] {
        let n = kind.private_len();
        assert!(write::pkcs8(&PrivateKey::Curve(make(kind, n, None))).is_ok());
        assert!(write::pkcs8(&PrivateKey::Curve(make(kind, n, Some(n)))).is_ok());
        for bad in [0, n - 1, n + 1] {
            assert!(
                matches!(
                    write::pkcs8(&PrivateKey::Curve(make(kind, bad, None))),
                    Err(KeyError::Invalid(_))
                ),
                "{kind:?} private {bad}"
            );
            assert!(
                matches!(
                    write::pkcs8(&PrivateKey::Curve(make(kind, n, Some(bad)))),
                    Err(KeyError::Invalid(_))
                ),
                "{kind:?} public {bad}"
            );
        }
        // Whatever the writer accepts parses back equal.
        let k = make(kind, n, Some(n));
        let der = write::pkcs8(&PrivateKey::Curve(k.clone())).unwrap();
        let PrivateKey::Curve(back) = parse(der.expose()).unwrap() else {
            panic!()
        };
        assert_eq!(
            (back.kind, &back.private_key, &back.public_key),
            (k.kind, &k.private_key, &k.public_key)
        );
    }
}
